#include <WiFi.h>
#include <WebServer.h>
#include <SPI.h>
#include <esp_wifi.h>

// ---------------- Pins ----------------
#define PIN_CE   1
#define PIN_CSN  2
#define PIN_SCK  42
#define PIN_MOSI 41
#define PIN_MISO 47
#define PIN_LED  48

// ---------------- Network ----------------
#define AP_SSID  "AEGIS-2.4"
#define AP_PASS  "diu12345"

// ---------------- Detection Thresholds ----------------
#define NCH        126
#define HOT_LVL    80.0f
#define WIDE_CH    50
#define NARROW_CH  2
#define TH_MGMT    15
#define TH_BCN_UNQ 20
#define BCN_RATIO  3
#define HOLD_MS    5000
#define RSSI_1M    (-42.0f)
#define PATH_N     2.8f

#if __has_include("font.h")
#include "font.h"
#define HAVE_FONT 1
#endif

// ---------------- Runtime Channel State ----------------
uint8_t wifiCh = 6;       // Active channel (1..13)
uint8_t nextCh = 0;       // Pending channel switch requested from dashboard
uint32_t switchAt = 0;    // Delay switch slightly so HTTP response reaches phone first

// =====================================================================
//  nRF24L01+ raw SPI driver
// =====================================================================
SPIClass nrfSPI(FSPI);
static const SPISettings nrfSet(8000000, MSBFIRST, SPI_MODE0);
bool nrfOk = false;

uint8_t nrfRead(uint8_t reg) {
  nrfSPI.beginTransaction(nrfSet);
  digitalWrite(PIN_CSN, LOW);
  nrfSPI.transfer(reg & 0x1F);
  uint8_t v = nrfSPI.transfer(0xFF);
  digitalWrite(PIN_CSN, HIGH);
  nrfSPI.endTransaction();
  return v;
}

void nrfWrite(uint8_t reg, uint8_t val) {
  nrfSPI.beginTransaction(nrfSet);
  digitalWrite(PIN_CSN, LOW);
  nrfSPI.transfer(0x20 | (reg & 0x1F));
  nrfSPI.transfer(val);
  digitalWrite(PIN_CSN, HIGH);
  nrfSPI.endTransaction();
}

bool nrfInit() {
  pinMode(PIN_CE, OUTPUT);  digitalWrite(PIN_CE, LOW);
  pinMode(PIN_CSN, OUTPUT); digitalWrite(PIN_CSN, HIGH);
  nrfSPI.begin(PIN_SCK, PIN_MISO, PIN_MOSI, -1);
  delay(100);

  nrfWrite(0x00, 0x03);
  delay(5);
  nrfWrite(0x01, 0x00);
  nrfWrite(0x02, 0x00);
  nrfWrite(0x06, 0x06);
  nrfWrite(0x05, 0x2A);

  return nrfRead(0x05) == 0x2A && nrfRead(0x06) == 0x06;
}

float lvl[NCH];
uint32_t sweeps = 0, sweepRate = 0;

void sweepOnce() {
  for (int c = 0; c < NCH; c++) {
    nrfWrite(0x05, c);
    digitalWrite(PIN_CE, HIGH);
    delayMicroseconds(170);
    digitalWrite(PIN_CE, LOW);
    float hit = (nrfRead(0x09) & 1) ? 100.0f : 0.0f;
    lvl[c] += (hit - lvl[c]) * 0.05f;
  }
  sweeps++;
}

uint8_t rfState = 0;
uint32_t rfHold = 0;
int rfPk = -1, hotCnt = 0;

void analyseRF() {
  int hot = 0, run = 0, best = 0, bestEnd = -1;
  for (int c = 0; c < NCH; c++) {
    if (lvl[c] >= HOT_LVL) {
      hot++;
      if (++run > best) { best = run; bestEnd = c; }
    } else run = 0;
  }
  hotCnt = hot;
  uint8_t s = hot >= WIDE_CH ? 2 : (hot >= NARROW_CH ? 1 : 0);
  if (s >= rfState) { rfState = s; if (s) rfHold = millis() + 3000; }
  else if (millis() > rfHold) rfState = s;
  rfPk = (hot && bestEnd >= 0) ? bestEnd - (best - 1) / 2 : -1;
}

// =====================================================================
//  Wi-Fi promiscuous sniffer
// =====================================================================
struct Talker {
  uint8_t mac[6];
  uint16_t de, di, bc, n;
  int32_t rs;
};
#define NT 40
Talker tk[NT];
int ntk = 0;
uint32_t cDe = 0, cDi = 0, cBc = 0;
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

static void sniff(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  auto *p = (wifi_promiscuous_pkt_t *)buf;
  if (p->rx_ctrl.sig_len < 24) return;
  const uint8_t *f = p->payload;
  uint8_t st = f[0] >> 4;
  if (st != 0xC && st != 0xA && st != 0x8) return;
  const uint8_t *src = f + 10;
  int rssi = p->rx_ctrl.rssi;

  portENTER_CRITICAL(&mux);
  if (st == 0xC) cDe++; else if (st == 0xA) cDi++; else cBc++;
  int i;
  for (i = 0; i < ntk; i++) if (!memcmp(tk[i].mac, src, 6)) break;
  if (i == ntk && ntk < NT) {
    memcpy(tk[i].mac, src, 6);
    tk[i].de = tk[i].di = tk[i].bc = tk[i].n = 0; tk[i].rs = 0;
    ntk++;
  }
  if (i < ntk) {
    if (st == 0xC) tk[i].de++; else if (st == 0xA) tk[i].di++; else tk[i].bc++;
    tk[i].rs += rssi; tk[i].n++;
  }
  portEXIT_CRITICAL(&mux);
}

struct Oui { uint8_t a, b, c; const char *n; };
const Oui OUI[] = {
  {0x24,0x0A,0xC4,"Espressif"}, {0x30,0xAE,0xA4,"Espressif"}, {0x7C,0xDF,0xA1,"Espressif"},
  {0xA4,0xCF,0x12,"Espressif"}, {0x84,0xF7,0x03,"Espressif"}, {0x3C,0x71,0xBF,"Espressif"},
  {0xEC,0x94,0xCB,"Espressif"}, {0x24,0x6F,0x28,"Espressif"},
  {0xB8,0x27,0xEB,"Raspberry Pi"}, {0xDC,0xA6,0x32,"Raspberry Pi"}, {0xE4,0x5F,0x01,"Raspberry Pi"},
  {0x00,0x03,0x93,"Apple"}, {0xF0,0x18,0x98,"Apple"},
  {0x50,0xC7,0xBF,"TP-Link"}, {0x14,0xCC,0x20,"TP-Link"},
  {0x3C,0x5A,0xB4,"Google"}, {0x00,0x1B,0x21,"Intel"},
};

const char *vendorOf(const uint8_t *m) {
  if (m[0] & 0x02) return "Random/spoofed";
  for (auto &o : OUI) if (o.a == m[0] && o.b == m[1] && o.c == m[2]) return o.n;
  return "Unknown";
}

float rssiToM(float rssi) {
  float d = powf(10.0f, (RSSI_1M - rssi) / (10.0f * PATH_N));
  return constrain(d, 0.3f, 300.0f);
}

struct Atk { char ty[20]; char mac[20]; char vd[20]; int rate; int rssi; float dm; } atk;
uint32_t atkUntil = 0;
uint32_t tWin = 0;
uint32_t lastDe = 0, lastDi = 0, lastBc = 0;

void rollWindow() {
  Talker t[NT]; int n; uint32_t de, di, bc;
  portENTER_CRITICAL(&mux);
  n = ntk; memcpy(t, tk, sizeof(Talker) * n);
  de = cDe; di = cDi; bc = cBc;
  ntk = 0; cDe = cDi = cBc = 0;
  portEXIT_CRITICAL(&mux);
  lastDe = de; lastDi = di; lastBc = bc;

  int uniq = 0, td = -1, tdi = -1, bs = -1, bestBcRssi = -200;
  for (int i = 0; i < n; i++) {
    if (t[i].bc) { uniq++; int r = t[i].rs / t[i].n; if (r > bestBcRssi) { bestBcRssi = r; bs = i; } }
    if (t[i].de && (td < 0 || t[i].de > t[td].de)) td = i;
    if (t[i].di && (tdi < 0 || t[i].di > t[tdi].di)) tdi = i;
  }

  const char *ty = nullptr; int idx = -1, rate = 0;
  if (de >= TH_MGMT)       { ty = "DEAUTH FLOOD";    idx = td;  rate = de; }
  else if (di >= TH_MGMT)  { ty = "DISASSOC FLOOD";  idx = tdi; rate = di; }
  else if (uniq >= TH_BCN_UNQ && bc < (uint32_t)(uniq * BCN_RATIO)) { ty = "BEACON SPAM"; idx = bs; rate = bc; }
  if (!ty) return;

  strlcpy(atk.ty, ty, sizeof atk.ty);
  atk.rate = rate;
  if (idx >= 0) {
    const uint8_t *m = t[idx].mac;
    snprintf(atk.mac, sizeof atk.mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    strlcpy(atk.vd, vendorOf(m), sizeof atk.vd);
    atk.rssi = t[idx].n ? t[idx].rs / t[idx].n : -90;
  } else {
    strcpy(atk.mac, "UNTRACKED"); strcpy(atk.vd, "Many sources"); atk.rssi = -90;
  }
  atk.dm = rssiToM(atk.rssi);
  atkUntil = millis() + HOLD_MS;
}

// =====================================================================
//  Dynamic AP + Sniffer Channel Switcher
// =====================================================================
void startWifiOnChannel(uint8_t ch) {
  wifiCh = constrain(ch, 1, 13);
  esp_wifi_set_promiscuous(false);
  WiFi.softAPdisconnect(false);
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
  WiFi.softAP(AP_SSID, AP_PASS, wifiCh, 0, 4);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20);

  // Reset sniffer counters & latched alert when changing channel
  portENTER_CRITICAL(&mux);
  ntk = 0; cDe = cDi = cBc = 0;
  portEXIT_CRITICAL(&mux);
  lastDe = lastDi = lastBc = 0;
  atkUntil = 0;

  wifi_promiscuous_filter_t flt; flt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&flt);
  esp_wifi_set_promiscuous_rx_cb(&sniff);
  esp_wifi_set_promiscuous(true);

  Serial.printf("Switched AP + Sniffer to Wi-Fi Channel %d (%d MHz)\n", wifiCh, 2407 + 5 * wifiCh);
}

// =====================================================================
//  Web Server
// =====================================================================
WebServer server(80);

String buildJson() {
  bool on = millis() < atkUntil;
  int lv = (on || rfState == 2) ? 2 : (rfState == 1 ? 1 : 0);
  const char *ty = on ? atk.ty : (rfState == 2 ? "WIDEBAND BARRAGE" : (rfState == 1 ? "NARROWBAND CARRIER" : "NONE"));
  String s; s.reserve(512);
  s += "{\"ch\":\"";
  for (int c = 0; c < NCH; c++) { int d = (int)(lvl[c] / 10.0f); s += (char)('0' + (d > 9 ? 9 : d)); }
  char b[360];
  snprintf(b, sizeof b,
    "\",\"lv\":%d,\"rf\":%d,\"pk\":%d,\"hc\":%d,\"wc\":%d,\"ty\":\"%s\",\"mac\":\"%s\",\"vd\":\"%s\","
    "\"rt\":%d,\"rs\":%d,\"dm\":%.1f,\"de\":%u,\"di\":%u,\"bc\":%u,\"up\":%lu,\"sw\":%u,\"nrf\":%d}",
    lv, rfState, rfPk, hotCnt, wifiCh, ty,
    on ? atk.mac : "--", on ? atk.vd : "--", on ? atk.rate : 0, on ? atk.rssi : 0, on ? atk.dm : 0.0f,
    (unsigned)lastDe, (unsigned)lastDi, (unsigned)lastBc, millis() / 1000, (unsigned)sweepRate, nrfOk ? 1 : 0);
  s += b;
  return s;
}

extern const char PAGE[] PROGMEM;

void ledUpdate() {
  static int8_t last = -1;
  bool on = millis() < atkUntil;
  int lv = (on || rfState == 2) ? 2 : (rfState == 1 ? 1 : 0);
  if (lv == last) return;
  last = lv;
  if (lv == 2) neopixelWrite(PIN_LED, 70, 0, 0);
  else if (lv == 1) neopixelWrite(PIN_LED, 50, 22, 0);
  else neopixelWrite(PIN_LED, 0, 40, 0);
}

void setup() {
  Serial.begin(115200);
  neopixelWrite(PIN_LED, 0, 0, 30);

  nrfOk = nrfInit();
  Serial.println(nrfOk ? "nRF24 OK" : "nRF24 NOT FOUND - check wiring / 3V3 / capacitor");

  startWifiOnChannel(wifiCh);

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/api", []() {
    server.sendHeader("Cache-Control", "no-store");
    server.send(200, "application/json", buildJson());
  });
  server.on("/ch", []() {
    server.sendHeader("Cache-Control", "no-store");
    if (server.hasArg("c")) {
      int req = server.arg("c").toInt();
      if (req >= 1 && req <= 13) {
        if (req != wifiCh) {
          nextCh = req;
          switchAt = millis() + 250; // Give browser 250ms to receive OK before radio hops
        }
        server.send(200, "application/json", "{\"ok\":true,\"wc\":" + String(req) + "}");
        return;
      }
    }
    server.send(400, "application/json", "{\"ok\":false}");
  });
#ifdef HAVE_FONT
  server.on("/f.ttf", []() { server.sendHeader("Cache-Control", "max-age=86400"); server.send_P(200, "font/ttf", (PGM_P)FONT_TTF, FONT_LEN); });
#endif
  server.onNotFound([]() { server.send(404, "text/plain", "nope"); });
  server.begin();

  tWin = millis();
  Serial.printf("AP \"%s\" ch %d  ->  http://192.168.4.1\n", AP_SSID, wifiCh);
}

void loop() {
  static uint32_t tRate = 0, nRate = 0;

  // Handle pending real-time channel switch requested from the dashboard
  if (nextCh != 0 && millis() >= switchAt) {
    uint8_t target = nextCh;
    nextCh = 0;
    startWifiOnChannel(target);
  }

  if (nrfOk) { sweepOnce(); analyseRF(); } else delay(20);
  if (millis() - tWin >= 1000) { tWin += 1000; rollWindow(); }
  if (millis() - tRate >= 1000) { tRate = millis(); sweepRate = sweeps - nRate; nRate = sweeps; }

  server.handleClient();
  ledUpdate();
}

// =====================================================================
//  Dashboard HTML/CSS/JS with Real-Time Channel Selector
// =====================================================================
const char PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS-2.4 airspace watch</title>
<style>
@font-face{font-family:VT;src:url(/f.ttf) format("truetype");size-adjust:122%;font-display:swap}
:root{--g:#39ff6a;--gd:#1f8f3f;--gk:#0c2a15;--bg:#020f08;--am:#ffcc00;--rd:#ff2e4d}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--g)}
body{font:15px/1.3 VT,"Lucida Console",Consolas,monospace;letter-spacing:.05em;min-height:100vh;padding:10px 14px 18px}
body::after{content:"";position:fixed;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(0,0,0,.2) 0 1px,transparent 1px 3px)}
header{display:flex;justify-content:space-between;align-items:baseline;gap:12px;border-bottom:1px solid var(--gk);padding-bottom:8px;margin-bottom:12px;color:var(--gd)}
header b{color:var(--g);font-weight:400;font-size:1.25em}
main{display:grid;grid-template-columns:minmax(0,1fr) 350px;gap:20px;max-width:1160px;margin:auto}
#scope{display:flex;justify-content:center;align-items:flex-start;min-width:0}
canvas{display:block;max-width:100%}
aside{display:flex;flex-direction:column;gap:15px;min-width:0}
h1{font-weight:400;font-size:2.5em;line-height:1;letter-spacing:.08em;margin:2px 0 4px}
#sub{color:var(--gd);min-height:1.3em}
.k{color:var(--gd);font-size:.95em;display:flex;justify-content:space-between;align-items:center}
.chbar{display:flex;gap:6px;margin-top:6px;align-items:center}
.chbtn,select{background:#04180c;color:var(--g);border:1px solid var(--gd);font:inherit;padding:4px 8px;cursor:pointer;letter-spacing:.05em}
.chbtn:hover,select:hover{border-color:var(--g);background:#092b16}
.chbtn.act{background:var(--g);color:var(--bg);border-color:var(--g);font-weight:bold}
select{flex:1}
dl{display:grid;grid-template-columns:auto 1fr;column-gap:8px;row-gap:5px;margin-top:6px}
dt{color:var(--gd);display:flex;align-items:baseline;white-space:nowrap}
dt::after{content:"";flex:1;min-width:10px;margin-left:6px;border-bottom:1px dotted var(--gk);transform:translateY(-3px)}
dd{text-align:right;overflow-wrap:anywhere;min-height:1.3em}
#spec{width:100%;height:58px;display:block;border-bottom:1px solid var(--gd)}
.sc{display:flex;justify-content:space-between;color:var(--gd);font-size:.9em;margin-top:3px}
#log{list-style:none;color:var(--gd);min-height:7.5em}
#log li{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#log li:first-child{color:var(--g)}
body[data-l="1"] h1,body[data-l="1"] #sub{color:var(--am)}
body[data-l="2"] h1{color:var(--rd);animation:bl 1s steps(2,jump-none) infinite}
body[data-l="2"] #sub,body[data-l="2"] #mac,body[data-l="2"] #ty{color:var(--rd)}
body[data-l="2"] header{border-color:var(--rd)}
@keyframes bl{50%{opacity:.35}}
@media(prefers-reduced-motion:reduce){body[data-l="2"] h1{animation:none}}
@media(max-width:900px){main{grid-template-columns:1fr}h1{font-size:2.2em}}
</style></head><body data-l="0">
<header><span><b>AEGIS-2.4</b> 2.4 GHz airspace watch</span><span id="hd">link: waiting</span></header>
<main>
<div id="scope"><canvas id="rd"></canvas></div>
<aside>
 <section><p class="k">Airspace</p><h1 id="st">CLEAR</h1><p id="sub">&nbsp;</p></section>
 <section>
  <p class="k"><span>Sniffer target channel</span><span id="wclbl" style="color:var(--g)">CH 6 (2437 MHz)</span></p>
  <div class="chbar">
   <button class="chbtn" data-c="1" onclick="setCh(1)">CH 1</button>
   <button class="chbtn act" data-c="6" onclick="setCh(6)">CH 6</button>
   <button class="chbtn" data-c="11" onclick="setCh(11)">CH 11</button>
   <select id="chsel" onchange="setCh(+this.value)" title="Select any channel 1-13"></select>
  </div>
 </section>
 <section><p class="k">Attacker intel</p>
  <dl>
   <dt>Threat</dt><dd id="ty">NONE</dd>
   <dt>Source MAC</dt><dd id="mac">--</dd>
   <dt>Vendor</dt><dd id="vd">--</dd>
   <dt>Packet rate</dt><dd id="rt">--</dd>
   <dt>Signal</dt><dd id="rs">--</dd>
   <dt>Est. range</dt><dd id="dm">--</dd>
  </dl></section>
 <section><p class="k">Spectrum, 2400 to 2525 MHz</p><canvas id="spec"></canvas>
  <div class="sc"><span>2400</span><span id="midlbl">2437 (ch 6)</span><span>2525</span></div>
  <dl>
   <dt>RF energy</dt><dd id="rf">--</dd>
   <dt>Hot channels</dt><dd id="hc">--</dd>
   <dt>Wi-Fi frames/s</dt><dd id="fr">--</dd>
  </dl></section>
 <section><p class="k">Event log</p><ul id="log"></ul></section>
</aside></main>
<script>
const TAU=Math.PI*2,N=126,PER=4.5,$=i=>document.getElementById(i);
const FM="VT,'Lucida Console',Consolas,monospace",BG="#031007";
const C=$("rd"),X=C.getContext("2d"),B=document.createElement("canvas"),P=document.createElement("canvas"),
      BX=B.getContext("2d"),PX=P.getContext("2d"),SP=$("spec"),SX=SP.getContext("2d");
let S=0,R=0,CX=0,dpr=1,sw=0,last=0,lvl=new Array(N).fill(0),D=null,lastOk=0,logs=[],pk="",activeCh=6,switching=false;
const demo=location.hash=="#demo",clamp=(v,a,b)=>Math.min(b,Math.max(a,v));
const pt=(az,r)=>[CX+Math.cos(az-Math.PI/2)*r,CX+Math.sin(az-Math.PI/2)*r];
const azf=f=>(f-2400+.5)/N*TAU, azc=c=>(c+.5)/N*TAU;

// Populate 1-13 channel dropdown
for(let c=1;c<=13;c++){
  const o=document.createElement("option");
  o.value=c;o.textContent="Ch "+c+" ("+(2407+5*c)+")";
  if(c==6)o.selected=true;
  $("chsel").appendChild(o);
}

async function setCh(c){
  if(c<1||c>13||c==activeCh)return;
  switching=true;
  activeCh=c;
  syncChUI(c);
  log("tuning sniffer & AP to CH "+c+"...");
  set("sub","switching to CH "+c+" (re-syncing Wi-Fi)...");
  if(demo){switching=false;return}
  try{await fetch("/ch?c="+c,{cache:"no-store"})}catch(e){}
  setTimeout(()=>{switching=false},2000);
}

function syncChUI(c){
  $("wclbl").textContent="CH "+c+" ("+(2407+5*c)+" MHz)";
  $("midlbl").textContent=(2407+5*c)+" (ch "+c+")";
  $("chsel").value=c;
  document.querySelectorAll(".chbtn").forEach(b=>b.classList.toggle("act",+b.dataset.c==c));
  grid();
}

function fit(){
  S=Math.max(280,Math.floor(Math.min($("scope").clientWidth,innerHeight-80,780)));
  dpr=Math.min(devicePixelRatio||1,2);CX=S/2;R=S*.36;
  for(const c of[C,B,P])c.width=c.height=S*dpr;
  C.style.width=C.style.height=S+"px";
  for(const g of[X,BX,PX])g.setTransform(dpr,0,0,dpr,0,0);
  const w=SP.clientWidth;SP.width=w*dpr;SP.height=58*dpr;SX.setTransform(dpr,0,0,dpr,0,0);
  grid();
}
function grid(){
  const g=BX,fs=Math.max(11,S*.028);
  g.clearRect(0,0,S,S);g.font=fs+"px "+FM;g.textAlign="center";g.textBaseline="middle";
  g.strokeStyle="#0c2a15";g.lineWidth=1;
  for(const p of[0,.25,.5,.75,1]){g.beginPath();g.arc(CX,CX,R*(.1+.9*p),0,TAU);g.strokeStyle=p==1?"#1f8f3f":"#0c2a15";g.stroke()}
  g.strokeStyle="#0c2a15";
  for(let c=0;c<N;c+=10){const[x0,y0]=pt(c/N*TAU,R*.1),[x1,y1]=pt(c/N*TAU,R);g.beginPath();g.moveTo(x0,y0);g.lineTo(x1,y1);g.stroke()}
  g.strokeStyle="#1f8f3f";
  for(let c=0;c<N;c++){const a=c/N*TAU,l=c%10==0?.022:c%5==0?.015:.008,[x0,y0]=pt(a,R),[x1,y1]=pt(a,R+S*l);g.beginPath();g.moveTo(x0,y0);g.lineTo(x1,y1);g.stroke()}
  g.fillStyle="#2fe659";g.lineJoin="round";
  for(let c=0;c<N;c+=10){const[x,y]=pt(c/N*TAU,R+S*.095);g.fillText(2400+c,x,y)}

  // Draw standard 1, 6, 11 arcs plus highlight the currently tuned sniffer channel
  const chs=new Set([1,6,11,activeCh]);
  for(const ch of chs){
    const f=2407+5*ch,a0=(f-11-2400+.5)/N*TAU-Math.PI/2,a1=(f+11-2400+.5)/N*TAU-Math.PI/2;
    const isAct=(ch==activeCh);
    g.lineWidth=isAct?4.5:2.5;
    g.strokeStyle=isAct?"#ffcc00":"#39ff6a";
    g.globalAlpha=isAct?.85:.45;
    g.beginPath();g.arc(CX,CX,R+S*.032,a0,a1);g.stroke();g.globalAlpha=1;
    const[x,y]=pt(azf(f),R+S*.056);
    g.fillStyle=isAct?"#ffcc00":"#39ff6a";
    g.fillText((isAct?"*":"")+"Ch "+ch,x,y);
  }

  g.lineWidth=4;g.strokeStyle=BG;g.fillStyle="#2fe659";
  [["25",.25],["50",.5],["75",.75],["100",1]].forEach(([t,p])=>{const[x,y]=pt(azc(5),R*(.1+.9*p));g.strokeText(t,x,y);g.fillText(t,x,y)});
  g.fillStyle="#1f8f3f";g.textBaseline="top";g.textAlign="left";g.fillText("PPI 2400-2525 MHz",6,6);
  g.textAlign="right";g.fillText("sweep "+PER+" s",S-6,6);
  g.textBaseline="bottom";g.textAlign="left";g.fillText("radius = activity %",6,S-6);
}
function blip(c){
  const d=+D.ch[c];if(!d)return;lvl[c]=d;
  const r=R*(.1+.9*d/9),[x,y]=pt(azc(c),r),hot=d>=8;
  if(hot){const[x0,y0]=pt(azc(c),R*.1);PX.strokeStyle="rgba(255,176,0,.45)";PX.lineWidth=1;PX.beginPath();PX.moveTo(x0,y0);PX.lineTo(x,y);PX.stroke()}
  PX.fillStyle=hot?"#ffcc00":"#39ff6a";const z=1.5+d*S/1100;PX.fillRect(x-z,y-z,z*2,z*2);
}
function reticle(az,p,txt,ts){
  const r=R*(.1+.9*p),[x,y]=pt(az,r),k=S*.035,fs=Math.max(11,S*.028),t=ts/700;
  X.strokeStyle=X.fillStyle="#ff2e4d";X.lineWidth=2;
  X.setLineDash([4,6]);const[ox,oy]=pt(az,R*.1);X.beginPath();X.moveTo(ox,oy);X.lineTo(x,y);X.stroke();X.setLineDash([]);
  for(let i=0;i<4;i++){const b=t+i*Math.PI/2;X.beginPath();X.arc(x,y,k,b,b+.9);X.stroke()}
  X.font=fs+"px "+FM;X.textBaseline="middle";
  const w=X.measureText(txt).width;let tx=x<CX?x+k+8:x-k-8,al=x<CX?"left":"right";
  if(al=="left"&&tx+w>S-4){tx=x-k-8;al="right"}if(al=="right"&&tx-w<4){tx=x+k+8;al="left"}
  X.textAlign=al;X.lineWidth=4;X.strokeStyle=BG;X.strokeText(txt,tx,y);X.fillText(txt,tx,y);
}
function frame(ts){
  const dt=Math.min(.1,(ts-last)/1000||.016);last=ts;const a0=sw;sw=(sw+dt*TAU/PER)%TAU;
  if(D){
    PX.globalCompositeOperation="destination-out";PX.fillStyle="rgba(0,0,0,.045)";PX.fillRect(0,0,S,S);PX.globalCompositeOperation="source-over";
    for(let c=Math.floor(a0/TAU*N)%N,e=Math.floor(sw/TAU*N)%N;;c=(c+1)%N){blip(c);if(c==e)break}
  }
  X.clearRect(0,0,S,S);X.drawImage(B,0,0,S,S);X.drawImage(P,0,0,S,S);
  for(let i=0;i<34;i++){X.fillStyle="rgba(57,255,106,"+(.3*(1-i/34))+")";X.beginPath();X.moveTo(CX,CX);
    X.arc(CX,CX,R,sw-Math.PI/2-(i+1)*.013,sw-Math.PI/2-i*.013);X.fill()}
  const[ax,ay]=pt(sw,R);X.strokeStyle="#b6ffce";X.lineWidth=1.5;X.beginPath();X.moveTo(CX,CX);X.lineTo(ax,ay);X.stroke();
  if(D&&D.lv==2){
    let c=-1,p=.9;
    if(D.mac!="--"){c=2407+5*activeCh-2400;p=clamp((D.rs+95)/50,.15,1)}else if(D.pk>=0)c=D.pk;
    if(c>=0)reticle(azc(c),p,"LOCK "+D.ty,ts);
  }
  requestAnimationFrame(frame);
}
function spec(){
  const w=SP.clientWidth,h=58,bw=w/N;SX.clearRect(0,0,w,h);
  for(let c=0;c<N;c++){const d=+D.ch[c];if(!d)continue;SX.fillStyle=d>=8?"#ffcc00":"#39ff6a";const bh=Math.max(2,d/9*(h-4));SX.fillRect(c*bw,h-bh,Math.max(1,bw-1),bh)}
}
const set=(i,v)=>{$(i).textContent=v};
function log(t){const d=new Date(),s=[d.getHours(),d.getMinutes(),d.getSeconds()].map(v=>String(v).padStart(2,"0")).join(":");
  logs.unshift(s+"  "+t);logs.length=Math.min(logs.length,7);$("log").innerHTML=logs.map(l=>"<li>"+l+"</li>").join("")}
function ui(){
  if(!demo&&!switching&&D.wc&&D.wc!=activeCh){activeCh=D.wc;syncChUI(activeCh)}
  const L=D.lv;document.body.dataset.l=L;
  set("st",["CLEAR","ANOMALY","THREAT LOCK"][L]);
  set("sub",!D.nrf?"RF24 offline, check wiring":L?D.ty:"watching CH "+activeCh+" — no hostile emitters");
  set("ty",D.ty);set("mac",D.mac);set("vd",D.vd);
  set("rt",D.rt?D.rt+" pkt/s":"--");set("rs",D.rs?D.rs+" dBm":"--");set("dm",D.dm?"~ "+D.dm.toFixed(1)+" m":"--");
  set("rf",["none","narrowband","wideband"][D.rf]);set("hc",D.hc+" / 126");
  set("fr","de "+D.de+"  di "+D.di+"  bc "+D.bc);
  set("hd","uptime "+D.up+" s   sweeps "+D.sw+"/s");
  const k=L+D.ty+D.mac+activeCh;if(k!=pk){pk=k;log(L?"[CH "+activeCh+"] "+D.ty+(D.mac!="--"?" from "+D.mac:""):"[CH "+activeCh+"] airspace clear")}
  spec();
}
function fake(){
  const t=(Date.now()/1000)%24,a=t>8&&t<18;let s="";
  const cc=2407+5*activeCh-2400;
  for(let c=0;c<N;c++){let v=Math.random()<.1?Math.random()*5:0;if(Math.abs(c-cc)<9&&Math.random()<.5)v=3+Math.random()*3;
    if(a&&Math.abs(c-cc)<5)v=8+Math.random()*1.9;s+=Math.min(9,v|0)}
  return{ch:s,lv:a?2:0,rf:a?1:0,pk:a?cc:-1,hc:a?9:0,wc:activeCh,ty:a?"DEAUTH FLOOD":"NONE",mac:a&&t>10?"DE:AD:BE:EF:00:42":"--",
    vd:a?"Espressif":"--",rt:a?212:0,rs:a?-47:0,dm:a?3.8:0,de:a?212:0,di:0,bc:14,up:t|0,sw:31,nrf:1}
}
async function poll(){
  try{D=demo?fake():await(await fetch("/api",{cache:"no-store"})).json();lastOk=Date.now();ui()}catch(e){}
  setTimeout(poll,250);
}
setInterval(()=>{if(Date.now()-lastOk>2500){set("hd","link lost, retrying");set("sub","reconnecting to CH "+activeCh+"...")}},1000);
addEventListener("resize",fit);
(document.fonts&&document.fonts.load("16px VT").then(fit,()=>{}));
fit();poll();requestAnimationFrame(frame);
</script></body></html>)HTML";