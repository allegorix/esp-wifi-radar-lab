import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { CSS2DRenderer, CSS2DObject } from "three/addons/renderers/CSS2DRenderer.js";

const TARGET = "Airtel_alan_8063";
const canvas = document.getElementById("c");
const listEl = document.getElementById("list");

const scene = new THREE.Scene();
scene.fog = new THREE.FogExp2(0x02060c, 0.018);
scene.background = new THREE.Color(0x02060c);

const camera = new THREE.PerspectiveCamera(55, innerWidth / innerHeight, 0.1, 200);
camera.position.set(28, 22, 34);

const renderer = new THREE.WebGLRenderer({ canvas, antialias: true });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
renderer.setSize(innerWidth, innerHeight);

const labelRenderer = new CSS2DRenderer();
labelRenderer.setSize(innerWidth, innerHeight);
labelRenderer.domElement.id = "labels";
labelRenderer.domElement.style.pointerEvents = "none";
document.body.appendChild(labelRenderer.domElement);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.target.set(0, 0, 0);
controls.maxDistance = 90;
controls.minDistance = 10;

scene.add(new THREE.AmbientLight(0x1a3a30, 0.7));
const lamp = new THREE.PointLight(0x66ffcc, 2.4, 80);
lamp.position.set(0, 8, 0);
scene.add(lamp);
const lamp2 = new THREE.PointLight(0xffaa55, 1.4, 50);
lamp2.position.set(6, 4, -4);
scene.add(lamp2);

function hashAngle(mac) {
  let h = 2166136261;
  for (let i = 0; i < mac.length; i++) {
    h ^= mac.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) % 360) * (Math.PI / 180);
}

function rssiToR(rssi) {
  const c = Math.max(-95, Math.min(-28, rssi ?? -80));
  return 3.2 + ((-28 - c) / 67) * 26;
}

function chToY(ch) {
  const c = Math.max(1, Math.min(13, ch || 6));
  return (c - 7) * 1.65;
}

function posFor(node) {
  const ang = hashAngle(node.mac);
  const r = rssiToR(node.rssi);
  const y = chToY(node.channel);
  return new THREE.Vector3(Math.cos(ang) * r, y, Math.sin(ang) * r);
}

const ringMat = new THREE.LineBasicMaterial({ color: 0x1dff9a, transparent: true, opacity: 0.28 });
for (const dBm of [-40, -55, -70, -85]) {
  const r = rssiToR(dBm);
  const g = new THREE.BufferGeometry().setFromPoints(
    Array.from({ length: 97 }, (_, i) => {
      const a = (i / 96) * Math.PI * 2;
      return new THREE.Vector3(Math.cos(a) * r, 0, Math.sin(a) * r);
    })
  );
  scene.add(new THREE.Line(g, ringMat));
}

const grid = new THREE.PolarGridHelper(32, 16, 8, 64, 0x063a2c, 0x04241c);
grid.position.y = -0.02;
scene.add(grid);

const floor = new THREE.Mesh(
  new THREE.CircleGeometry(32.4, 80),
  new THREE.MeshBasicMaterial({ color: 0x04160f, transparent: true, opacity: 0.55, side: THREE.DoubleSide })
);
floor.rotation.x = -Math.PI / 2;
scene.add(floor);

for (let ch = 1; ch <= 13; ch++) {
  const y = chToY(ch);
  const g = new THREE.BufferGeometry().setFromPoints(
    Array.from({ length: 65 }, (_, i) => {
      const a = (i / 64) * Math.PI * 2;
      return new THREE.Vector3(Math.cos(a) * 31.6, y, Math.sin(a) * 31.6);
    })
  );
  scene.add(new THREE.Line(g, new THREE.LineBasicMaterial({ color: 0x0b4, transparent: true, opacity: 0.08 })));
}

const sweepGeo = new THREE.CircleGeometry(32, 48, 0, Math.PI * 0.18);
sweepGeo.rotateX(-Math.PI / 2);
const sweep = new THREE.Mesh(
  sweepGeo,
  new THREE.MeshBasicMaterial({
    color: 0x3dffc3,
    transparent: true,
    opacity: 0.09,
    side: THREE.DoubleSide,
    depthWrite: false,
  })
);
scene.add(sweep);

function makeSensor(color, x) {
  const g = new THREE.Group();
  const core = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.55),
    new THREE.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.8, metalness: 0.2, roughness: 0.4 })
  );
  g.add(core);
  const halo = new THREE.Mesh(
    new THREE.RingGeometry(0.8, 1.15, 24),
    new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.5, side: THREE.DoubleSide })
  );
  halo.rotation.x = -Math.PI / 2;
  g.add(halo);
  g.position.set(x, 0.4, 0);
  scene.add(g);
  return g;
}
const sensor8266 = makeSensor(0x3dffc3, -1.3);
const sensor32 = makeSensor(0xffb14a, 1.3);

const nodeGroup = new THREE.Group();
scene.add(nodeGroup);
const nodes = new Map();

const WAVE_POOL = 90;
const waves = [];
const waveGeo = new THREE.RingGeometry(0.15, 0.42, 40);
for (let i = 0; i < WAVE_POOL; i++) {
  const m = new THREE.Mesh(
    waveGeo,
    new THREE.MeshBasicMaterial({
      color: 0x3dffc3,
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
      depthWrite: false,
    })
  );
  m.visible = false;
  m.userData = { life: 0, max: 1, speed: 8 };
  scene.add(m);
  waves.push(m);
}

function colorFor(type, ssid, src) {
  if (ssid === TARGET) return 0xffe566;
  if (type === "Beacon") return src === "esp32" ? 0xffc46b : 0x3dffc3;
  if (type === "ProbeReq" || type === "ProbeResp") return 0x6ea8ff;
  if (type.includes("Data") || type === "Null") return 0xff7a45;
  if (type === "Auth") return 0xff4fd8;
  return 0x9ff;
}

function spawnWave(p, type, ssid, src) {
  const w = waves.find((x) => !x.visible) || waves[Math.floor(Math.random() * waves.length)];
  w.position.copy(p);
  w.lookAt(p.x, p.y + 1, p.z);
  w.rotation.x = -Math.PI / 2;
  w.scale.set(0.4, 0.4, 0.4);
  w.material.color.setHex(colorFor(type, ssid, src));
  w.material.opacity = ssid === TARGET ? 0.85 : 0.55;
  w.visible = true;
  w.userData.life = 0;
  w.userData.max = ssid === TARGET ? 2.6 : 1.6;
  w.userData.speed = type === "Beacon" ? 7 : 11;
}

function ensureNode(n) {
  let rec = nodes.get(n.mac);
  if (!rec) {
    const geom = new THREE.SphereGeometry(0.42, 18, 14);
    const mat = new THREE.MeshStandardMaterial({
      color: 0x3dffc3,
      emissive: 0x3dffc3,
      emissiveIntensity: 0.7,
      roughness: 0.35,
    });
    const mesh = new THREE.Mesh(geom, mat);
    const div = document.createElement("div");
    div.className = "label3d";
    const lab = new CSS2DObject(div);
    lab.position.set(0, 0.55, 0);
    mesh.add(lab);
    nodeGroup.add(mesh);
    rec = { mesh, lab, div, target: new THREE.Vector3() };
    nodes.set(n.mac, rec);
  }
  rec.target.copy(posFor(n));
  const target = n.ssid === TARGET;
  rec.mesh.material.color.setHex(target ? 0xffe566 : n.rssi_32 != null && n.rssi_8266 != null ? 0xb8f : 0x3dffc3);
  rec.mesh.material.emissive.copy(rec.mesh.material.color);
  const s = 0.55 + Math.min(2.2, (n.beacons + n.data) / 80);
  rec.mesh.scale.setScalar(s);
  rec.div.textContent = n.ssid || n.mac.slice(12);
  rec.div.className = "label3d" + (target ? " target" : "");
  rec.last = n.last;
  return rec;
}

function renderList(arr) {
  const top = [...arr].sort((a, b) => (b.rssi ?? -120) - (a.rssi ?? -120)).slice(0, 18);
  listEl.innerHTML = top
    .map((n) => {
      const r6 = n.rssi_8266 == null ? "—" : `${n.rssi_8266}`;
      const r3 = n.rssi_32 == null ? "—" : `${n.rssi_32}`;
      const name = n.ssid ? `<span class="ssid">${n.ssid}</span>` : n.mac;
      return `<div class="node"><div><div class="id">${name}</div>
        <div class="meta">${n.mac} · ch${n.channel} · ${n.kind}</div></div>
        <div class="meta">8266 ${r6}<br>32 ${r3}</div></div>`;
    })
    .join("");
}

let latest = { nodes: [], sensors: {} };

function onState(s) {
  latest = s;
  const nodesArr = s.nodes || [];
  const seen = new Set();
  for (const n of nodesArr) {
    seen.add(n.mac);
    ensureNode(n);
  }
  for (const [mac, rec] of nodes) {
    if (!seen.has(mac)) {
      nodeGroup.remove(rec.mesh);
      rec.div.remove();
      nodes.delete(mac);
    }
  }
  const sen = s.sensors || {};
  const a = sen.esp8266 || {};
  const b = sen.esp32 || {};
  const c6 = document.getElementById("s8266");
  const c3 = document.getElementById("s32");
  c6.textContent = `ESP8266 ${a.ok ? "live" : "down"} · ${a.pps || 0}/s · ch ${a.channel || "?"} · ${a.fw || ""}`;
  c3.textContent = `ESP32 ${b.ok ? "live" : "down"} · ${b.pps || 0}/s · ch ${b.channel || "?"} · ${b.fw || ""}`;
  c6.className = "chip " + (a.ok ? "ok" : "warn");
  c3.className = "chip esp32 " + (b.ok ? "" : "warn");
  document.getElementById("spps").textContent = `${(a.pps || 0) + (b.pps || 0)} pkt/s`;
  document.getElementById("snodes").textContent = `${nodesArr.length} emitters`;
  renderList(nodesArr);
}

function onWave(w) {
  const rec = nodes.get(w.mac);
  const p = rec ? rec.mesh.position.clone() : posFor({ mac: w.mac, rssi: w.rssi, channel: w.ch });
  spawnWave(p, w.type, w.ssid, w.src);
}

const es = new EventSource("/events");
es.addEventListener("state", (ev) => onState(JSON.parse(ev.data)));
es.addEventListener("wave", (ev) => onWave(JSON.parse(ev.data)));

document.getElementById("bottom").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-cmd]");
  if (!btn) return;
  const which = document.getElementById("which").value;
  fetch("/api/cmd", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cmd: btn.dataset.cmd, which }),
  });
});

window.addEventListener("resize", () => {
  camera.aspect = innerWidth / innerHeight;
  camera.updateProjectionMatrix();
  renderer.setSize(innerWidth, innerHeight);
  labelRenderer.setSize(innerWidth, innerHeight);
});

const clock = new THREE.Clock();
function tick() {
  const dt = Math.min(0.05, clock.getDelta());
  sweep.rotation.y += dt * 0.85;
  sensor8266.rotation.y += dt * 1.4;
  sensor32.rotation.y -= dt * 1.1;
  for (const rec of nodes.values()) {
    rec.mesh.position.lerp(rec.target, 0.08);
    rec.mesh.position.y += Math.sin(performance.now() / 420 + rec.target.x) * 0.003;
  }
  for (const w of waves) {
    if (!w.visible) continue;
    w.userData.life += dt;
    const t = w.userData.life;
    const sc = 0.4 + t * w.userData.speed;
    w.scale.set(sc, sc, sc);
    w.material.opacity = Math.max(0, (w.userData.max - t) / w.userData.max) * 0.6;
    if (t > w.userData.max) w.visible = false;
  }
  controls.update();
  renderer.render(scene, camera);
  labelRenderer.render(scene, camera);
  requestAnimationFrame(tick);
}
tick();
