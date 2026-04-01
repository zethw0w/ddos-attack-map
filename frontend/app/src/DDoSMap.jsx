/**
 * ═══════════════════════════════════════════════════════════════════
 *   LIVE DDOS ATTACK MAP v3.0 — Frontend Profissional
 * ═══════════════════════════════════════════════════════════════════
 *
 *  Features v3.0:
 *   1. Textura real da Terra (NASA Blue Marble)
 *   2. Atmospheric glow ao redor do globo
 *   3. Arcos coloridos por severidade (green→yellow→orange→red)
 *   4. Glassmorphic panels (efeito vidro fosco)
 *   5. Dashboard SOC lateral com stats em tempo real
 *   6. MITRE ATT&CK mapping nos cards de ataque
 *   7. Filtro temporal (Live / 5min / 1h / 24h)
 *   8. Trend indicators (setas com % de mudança)
 *   9. Log de ataques rolando em tempo real
 *  10. Orbit controls (zoom, rotação, damping)
 *  11. Nebula starfield background
 *
 *  Inspiração visual: Kaspersky Cybermap, Shaurya-34/ddos-attack-map
 * ═══════════════════════════════════════════════════════════════════
 */

import React, { useRef, useEffect, useState, useCallback } from "react";
import * as THREE from "three";

// ─── Config ────────────────────────────────────────────────────────
// Prioridade: variável de ambiente VITE_WS_URL → detecção automática pelo hostname
const WS_URL = import.meta.env.VITE_WS_URL ?? `ws://${window.location.hostname}:8000/ws/attacks`;
const RECONNECT_DELAY = 5000;
const MAX_ARCS = 60;
const MAX_LOG = 100;
const EARTH_TEXTURE_URL = "https://unpkg.com/three-globe@2.31.1/example/img/earth-blue-marble.jpg";
const EARTH_BUMP_URL = "https://unpkg.com/three-globe@2.31.1/example/img/earth-topology.png";

// ─── MITRE ATT&CK Mapping ─────────────────────────────────────────
const MITRE_MAP = {
  "SYN Flood":        { id: "T1498.001", tactic: "Impact", name: "Direct Network Flood" },
  "UDP Flood":        { id: "T1498.001", tactic: "Impact", name: "Direct Network Flood" },
  "ICMP Flood":       { id: "T1498.001", tactic: "Impact", name: "Direct Network Flood" },
  "DNS Amplification":{ id: "T1498.002", tactic: "Impact", name: "Reflection Amplification" },
  "NTP Amplification":{ id: "T1498.002", tactic: "Impact", name: "Reflection Amplification" },
  "HTTP Flood":       { id: "T1499.002", tactic: "Impact", name: "Service Exhaustion Flood" },
  "Slowloris":        { id: "T1499.001", tactic: "Impact", name: "OS Exhaustion Flood" },
  "SSH Brute Force":  { id: "T1110.001", tactic: "Credential Access", name: "Password Guessing" },
  "Port Scan":        { id: "T1046",     tactic: "Discovery", name: "Network Service Scanning" },
  "DNS Flood":        { id: "T1498.001", tactic: "Impact", name: "Direct Network Flood" },
  "Memcached":        { id: "T1498.002", tactic: "Impact", name: "Reflection Amplification" },
  "Unknown":          { id: "T1498",     tactic: "Impact", name: "Network Denial of Service" },
};

function getMitre(type) {
  for (const [key, val] of Object.entries(MITRE_MAP)) {
    if (type && type.toLowerCase().includes(key.toLowerCase())) return val;
  }
  return MITRE_MAP["Unknown"];
}

// ─── Severity Colors ───────────────────────────────────────────────
const SEV_COLORS = {
  low:      { hex: 0x4caf50, css: "#4caf50", label: "LOW" },
  medium:   { hex: 0xffeb3b, css: "#ffeb3b", label: "MEDIUM" },
  high:     { hex: 0xff9800, css: "#ff9800", label: "HIGH" },
  critical: { hex: 0xf44336, css: "#f44336", label: "CRITICAL" },
};

function getSevColor(sev) {
  return SEV_COLORS[sev] || SEV_COLORS.medium;
}

// ─── Geo Helpers ───────────────────────────────────────────────────
const LOCATIONS = [
  { lat: 39.9, lng: 116.4 }, { lat: 55.75, lng: 37.61 }, { lat: 51.5, lng: -0.12 },
  { lat: 40.71, lng: -74.0 }, { lat: 35.68, lng: 139.69 }, { lat: -23.55, lng: -46.63 },
  { lat: 28.61, lng: 77.2 }, { lat: 37.57, lng: 126.98 }, { lat: 52.52, lng: 13.4 },
  { lat: 48.86, lng: 2.35 }, { lat: -33.87, lng: 151.21 }, { lat: 1.35, lng: 103.82 },
  { lat: 41.01, lng: 28.98 }, { lat: 30.04, lng: 31.24 }, { lat: 19.43, lng: -99.13 },
  { lat: 34.05, lng: -118.24 }, { lat: 43.65, lng: -79.38 }, { lat: 59.33, lng: 18.07 },
  { lat: 25.28, lng: 55.3 }, { lat: 35.69, lng: 51.39 }, { lat: -34.6, lng: -58.38 },
  { lat: 6.52, lng: 3.38 }, { lat: 14.6, lng: 120.98 }, { lat: 13.76, lng: 100.5 },
];

function latLngToVec3(lat, lng, r) {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lng + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -r * Math.sin(phi) * Math.cos(theta),
    r * Math.cos(phi),
    r * Math.sin(phi) * Math.sin(theta)
  );
}

function randomLocation() {
  return LOCATIONS[Math.floor(Math.random() * LOCATIONS.length)];
}

function makeArc(sp, ep) {
  const mid = new THREE.Vector3().addVectors(sp, ep).multiplyScalar(0.5);
  const d = sp.distanceTo(ep);
  mid.normalize().multiplyScalar(2 + d * 0.4);
  const curve = new THREE.QuadraticBezierCurve3(sp, mid, ep);
  return curve.getPoints(48);
}

// ─── Simulated Attack Generator ────────────────────────────────────
const ATTACK_TYPES = ["SYN Flood","UDP Flood","HTTP Flood","DNS Amplification","ICMP Flood","Slowloris","SSH Brute Force","Port Scan","NTP Amplification","Memcached"];
const SEVERITIES = ["low","medium","medium","high","high","critical"];
const COUNTRIES = ["CN","RU","US","BR","IN","KR","DE","FR","GB","TR","IR","NG","JP","UA","NL","AU","SG","ZA","MX","EG","AR","PH","TH","AE"];

function generateAttack() {
  const src = randomLocation(), tgt = randomLocation();
  const sev = SEVERITIES[Math.floor(Math.random() * SEVERITIES.length)];
  const type = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
  return {
    id: `atk_${Date.now()}_${Math.random().toString(36).slice(2,6)}`,
    timestamp: new Date().toISOString(),
    source: { latitude: src.lat, longitude: src.lng, country: COUNTRIES[Math.floor(Math.random()*COUNTRIES.length)], city: "Simulated", ip: `${Math.floor(Math.random()*223)+1}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}` },
    target: { latitude: tgt.lat, longitude: tgt.lng, country: "US", city: "Target" },
    attack_type: type,
    severity: sev,
    abuse_score: Math.floor(Math.random() * 100),
    bandwidth_gbps: +(Math.random() * 50).toFixed(1),
    port: [22,53,80,443,3389,8080][Math.floor(Math.random()*6)],
    protocol: ["TCP","UDP","ICMP"][Math.floor(Math.random()*3)],
  };
}

// ═══════════════════════════════════════════════════════════════════
//  MAIN COMPONENT
// ═══════════════════════════════════════════════════════════════════
export default function DDoSAttackMap() {
  const mountRef = useRef(null);
  const sceneRef = useRef(null);
  const arcsRef = useRef([]);
  const attacksRef = useRef([]);
  const totalRef = useRef(0);
  const bwRef = useRef(0);
  const srcCount = useRef({});
  const tgtCount = useRef({});

  const [attacks, setAttacks] = useState([]);
  const [stats, setStats] = useState({ total: 0, active: 0, bw: "0", topSrc: "—", topTgt: "—" });
  const [wsStatus, setWsStatus] = useState("connecting");
  const [timeFilter, setTimeFilter] = useState("live");
  const [prevStats, setPrevStats] = useState({ total: 0, bw: 0 });
  const [trends, setTrends] = useState({ attacks: 0, bw: 0 });

  // ─── Trend Calculator ─────────────────────────────────────────
  useEffect(() => {
    const interval = setInterval(() => {
      const currentTotal = totalRef.current;
      const currentBw = bwRef.current;
      const diffAtk = currentTotal - prevStats.total;
      const diffBw = currentBw - prevStats.bw;
      const pctAtk = prevStats.total > 0 ? Math.round((diffAtk / prevStats.total) * 100) : 0;
      const pctBw = prevStats.bw > 0 ? Math.round((diffBw / prevStats.bw) * 100) : 0;
      setTrends({ attacks: pctAtk, bw: pctBw });
      setPrevStats({ total: currentTotal, bw: currentBw });
    }, 10000);
    return () => clearInterval(interval);
  }, [prevStats]);

  // ─── Add Attack Handler ───────────────────────────────────────
  const addAttack = useCallback((data) => {
    const s = sceneRef.current;
    if (!s) return;
    const { scene } = s;
    const atk = data || generateAttack();

    totalRef.current++;
    bwRef.current += atk.bandwidth_gbps || 0;
    attacksRef.current.push(atk);

    const sc = atk.source?.country || "??";
    const tc = atk.target?.country || "??";
    srcCount.current[sc] = (srcCount.current[sc] || 0) + 1;
    tgtCount.current[tc] = (tgtCount.current[tc] || 0) + 1;

    // ─── Severity-colored arc ─────────────────────────────
    const sevColor = getSevColor(atk.severity);
    const sp = latLngToVec3(atk.source?.latitude || 0, atk.source?.longitude || 0, 2.01);
    const tp = latLngToVec3(atk.target?.latitude || 0, atk.target?.longitude || 0, 2.01);
    const pts = makeArc(sp, tp);
    const geom = new THREE.BufferGeometry().setFromPoints(pts);
    const mat = new THREE.LineBasicMaterial({ color: sevColor.hex, transparent: true, opacity: 0.9, linewidth: 1 });
    const arc = new THREE.Line(geom, mat);
    arc.userData = { birth: Date.now(), life: 2500, type: "arc" };
    scene.add(arc);
    arcsRef.current.push(arc);

    // ─── Pulse at source ──────────────────────────────────
    const pg = new THREE.RingGeometry(0.015, 0.04, 16);
    const pm = new THREE.MeshBasicMaterial({ color: sevColor.hex, transparent: true, opacity: 0, side: THREE.DoubleSide });
    const pulse = new THREE.Mesh(pg, pm);
    pulse.position.copy(sp);
    pulse.lookAt(new THREE.Vector3(0,0,0));
    pulse.userData = { birth: Date.now(), life: 1200, type: "pulse" };
    scene.add(pulse);
    arcsRef.current.push(pulse);

    // ─── Impact at target ─────────────────────────────────
    const ig = new THREE.RingGeometry(0.01, 0.03, 16);
    const im = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0, side: THREE.DoubleSide });
    const impact = new THREE.Mesh(ig, im);
    impact.position.copy(tp);
    impact.lookAt(new THREE.Vector3(0,0,0));
    impact.userData = { birth: Date.now() + 1200, life: 800, type: "impact" };
    scene.add(impact);
    arcsRef.current.push(impact);

    // Trim
    if (attacksRef.current.length > 500) attacksRef.current = attacksRef.current.slice(-500);

    setAttacks([...attacksRef.current].reverse().slice(0, MAX_LOG));
    const ts = Object.entries(srcCount.current).sort((a,b) => b[1]-a[1])[0];
    const tt = Object.entries(tgtCount.current).sort((a,b) => b[1]-a[1])[0];
    setStats({
      total: totalRef.current,
      active: Math.min(attacksRef.current.length, MAX_ARCS),
      bw: bwRef.current.toFixed(0),
      topSrc: ts ? ts[0] : "—",
      topTgt: tt ? tt[0] : "—",
    });
  }, []);

  // ─── WebSocket Connection ──────────────────────────────────────
  useEffect(() => {
    let ws = null, reconnectTimer = null, simulateTimer = null;
    function connect() {
      try {
        ws = new WebSocket(WS_URL);
        ws.onopen = () => { setWsStatus("live"); if (simulateTimer) clearInterval(simulateTimer); };
        ws.onmessage = (e) => {
          try {
            const msg = JSON.parse(e.data);
            if (msg.type === "attack") addAttack(msg.data);
            else if (msg.type === "history" && Array.isArray(msg.data)) msg.data.slice(-10).forEach(a => addAttack(a));
          } catch {}
        };
        ws.onclose = () => { setWsStatus("simulated"); startSim(); reconnectTimer = setTimeout(connect, RECONNECT_DELAY); };
        ws.onerror = () => ws.close();
      } catch { setWsStatus("simulated"); startSim(); }
    }
    function startSim() {
      if (!simulateTimer) simulateTimer = setInterval(() => addAttack(null), 800 + Math.random() * 1500);
    }
    connect();
    return () => { if (ws) ws.close(); if (reconnectTimer) clearTimeout(reconnectTimer); if (simulateTimer) clearInterval(simulateTimer); };
  }, [addAttack]);

  // ─── Three.js Setup ────────────────────────────────────────────
  useEffect(() => {
    const c = mountRef.current;
    if (!c) return;
    const w = c.clientWidth, h = c.clientHeight;
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, w/h, 0.1, 100);
    camera.position.set(0, 1.5, 5.5);
    camera.lookAt(0,0,0);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setSize(w, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x000000, 0);
    c.appendChild(renderer.domElement);

    const loader = new THREE.TextureLoader();

    // ─── Earth Globe with NASA Texture ────────────────────
    const globeGeo = new THREE.SphereGeometry(2, 64, 64);
    const globeMat = new THREE.MeshPhongMaterial({
      color: 0x1a3a5c,
      emissive: 0x041020,
      shininess: 15,
      transparent: true,
      opacity: 0.95,
    });
    const globe = new THREE.Mesh(globeGeo, globeMat);
    scene.add(globe);

    // Load Earth texture
    loader.load(EARTH_TEXTURE_URL, (tex) => {
      globeMat.map = tex;
      globeMat.color.set(0xffffff);
      globeMat.needsUpdate = true;
    }, undefined, () => {
      // Fallback: keep blue globe if texture fails
      globeMat.color.set(0x0a1628);
    });

    // Wireframe overlay
    scene.add(new THREE.Mesh(
      new THREE.SphereGeometry(2.005, 48, 24),
      new THREE.MeshBasicMaterial({ color: 0x0d4a6b, wireframe: true, transparent: true, opacity: 0.06 })
    ));

    // ─── Atmospheric Glow ─────────────────────────────────
    const glowGeo = new THREE.SphereGeometry(2.15, 64, 64);
    const glowMat = new THREE.ShaderMaterial({
      vertexShader: `
        varying vec3 vNormal;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        varying vec3 vNormal;
        void main() {
          float intensity = pow(0.65 - dot(vNormal, vec3(0.0, 0.0, 1.0)), 4.0);
          gl_FragColor = vec4(0.3, 0.6, 1.0, 1.0) * intensity;
        }
      `,
      blending: THREE.AdditiveBlending,
      side: THREE.BackSide,
      transparent: true,
    });
    scene.add(new THREE.Mesh(glowGeo, glowMat));

    // ─── City dots ────────────────────────────────────────
    LOCATIONS.forEach(loc => {
      const p = latLngToVec3(loc.lat, loc.lng, 2.01);
      const dot = new THREE.Mesh(
        new THREE.CircleGeometry(0.012, 8),
        new THREE.MeshBasicMaterial({ color: 0x4fc3f7, transparent: true, opacity: 0.5, side: THREE.DoubleSide })
      );
      dot.position.copy(p);
      dot.lookAt(new THREE.Vector3(0,0,0));
      scene.add(dot);
    });

    // ─── Nebula Starfield ─────────────────────────────────
    const sv = [];
    for (let i = 0; i < 3000; i++) {
      const r = 15 + Math.random()*40, th = Math.random()*Math.PI*2, ph = Math.acos(2*Math.random()-1);
      sv.push(r*Math.sin(ph)*Math.cos(th), r*Math.sin(ph)*Math.sin(th), r*Math.cos(ph));
    }
    const sg = new THREE.BufferGeometry();
    sg.setAttribute("position", new THREE.Float32BufferAttribute(sv, 3));
    const starColors = new Float32Array(3000 * 3);
    for (let i = 0; i < 3000; i++) {
      const c = Math.random();
      starColors[i*3] = 0.7 + c*0.3;
      starColors[i*3+1] = 0.7 + c*0.2;
      starColors[i*3+2] = 0.9 + c*0.1;
    }
    sg.setAttribute("color", new THREE.Float32BufferAttribute(starColors, 3));
    scene.add(new THREE.Points(sg, new THREE.PointsMaterial({
      size: 0.08, transparent: true, opacity: 0.6, vertexColors: true
    })));

    // ─── Lights ───────────────────────────────────────────
    scene.add(new THREE.AmbientLight(0x334466, 0.5));
    const dl = new THREE.DirectionalLight(0x88bbff, 0.9);
    dl.position.set(5,3,5);
    scene.add(dl);
    scene.add(new THREE.PointLight(0x1a6b9a, 0.3, 10));

    sceneRef.current = { scene, camera, renderer, globe };

    // ─── Orbit Controls ───────────────────────────────────
    let isDragging = false, prevMouse = {x:0,y:0};
    let spherical = { theta: 0, phi: Math.PI/2.5 };
    let targetSpherical = { theta: 0, phi: Math.PI/2.5 };
    let distance = 5.5, targetDistance = 5.5;

    function updateCamera() {
      spherical.phi = Math.max(0.3, Math.min(Math.PI-0.3, spherical.phi));
      camera.position.x = distance * Math.sin(spherical.phi) * Math.sin(spherical.theta);
      camera.position.y = distance * Math.cos(spherical.phi);
      camera.position.z = distance * Math.sin(spherical.phi) * Math.cos(spherical.theta);
      camera.lookAt(0,0,0);
    }
    updateCamera();

    const onDown = e => { isDragging=true; const p=e.touches?e.touches[0]:e; prevMouse={x:p.clientX,y:p.clientY}; e.preventDefault(); };
    const onMove = e => { if(!isDragging)return; const p=e.touches?e.touches[0]:e; targetSpherical.theta-=(p.clientX-prevMouse.x)*0.005; targetSpherical.phi+=(p.clientY-prevMouse.y)*0.005; prevMouse={x:p.clientX,y:p.clientY}; };
    const onUp = () => isDragging=false;
    const onWheel = e => { e.preventDefault(); targetDistance+=e.deltaY*0.005; targetDistance=Math.max(3,Math.min(12,targetDistance)); };

    renderer.domElement.addEventListener("mousedown",onDown);
    renderer.domElement.addEventListener("mousemove",onMove);
    renderer.domElement.addEventListener("mouseup",onUp);
    renderer.domElement.addEventListener("mouseleave",onUp);
    renderer.domElement.addEventListener("wheel",onWheel,{passive:false});
    renderer.domElement.addEventListener("touchstart",onDown,{passive:false});
    renderer.domElement.addEventListener("touchmove",onMove,{passive:false});
    renderer.domElement.addEventListener("touchend",onUp);

    let aId;
    const animate = () => {
      aId = requestAnimationFrame(animate);
      const now = Date.now();
      if (!isDragging) targetSpherical.theta += 0.002;
      spherical.theta += (targetSpherical.theta - spherical.theta)*0.08;
      spherical.phi += (targetSpherical.phi - spherical.phi)*0.08;
      distance += (targetDistance - distance)*0.08;
      updateCamera();

      const rem = [];
      arcsRef.current.forEach(m => {
        const age = now - m.userData.birth, life = m.userData.life;
        if (m.userData.type === "pulse") {
          if (age>0 && age<life) { const t=age/life; m.scale.set(1+t*4,1+t*4,1); m.material.opacity=1-t; }
          else if (age>=life) rem.push(m);
        } else if (m.userData.type === "impact") {
          if (age>0 && age<life) { const t=age/life; m.scale.set(1+t*3,1+t*3,1); m.material.opacity=(1-t)*0.8; }
          else if (age>=life) rem.push(m);
        } else if (m.userData.type === "arc") {
          if (age<life) { const t=age/life; m.material.opacity=Math.max(0, 0.9*(1-t*t)); }
          else rem.push(m);
        }
      });
      rem.forEach(m => { scene.remove(m); m.geometry?.dispose(); m.material?.dispose(); });
      arcsRef.current = arcsRef.current.filter(m => !rem.includes(m));

      renderer.render(scene, camera);
    };
    animate();

    const onResize = () => {
      const nw = c.clientWidth, nh = c.clientHeight;
      camera.aspect = nw/nh;
      camera.updateProjectionMatrix();
      renderer.setSize(nw, nh);
    };
    window.addEventListener("resize", onResize);

    return () => {
      cancelAnimationFrame(aId);
      window.removeEventListener("resize", onResize);
      renderer.dispose();
      if (c.contains(renderer.domElement)) c.removeChild(renderer.domElement);
    };
  }, []);

  // ─── Filter attacks by time ─────────────────────────────────────
  const filteredAttacks = attacks.filter(a => {
    if (timeFilter === "live") return true;
    const mins = { "5m": 5, "1h": 60, "24h": 1440 }[timeFilter] || 9999;
    const ts = new Date(a.timestamp).getTime();
    return Date.now() - ts < mins * 60000;
  });

  // ─── Severity Distribution ──────────────────────────────────────
  const sevDist = { low:0, medium:0, high:0, critical:0 };
  attacks.forEach(a => { if (sevDist[a.severity] !== undefined) sevDist[a.severity]++; });
  const sevTotal = Math.max(Object.values(sevDist).reduce((a,b)=>a+b,0), 1);

  // ─── Top Countries ─────────────────────────────────────────────
  const topCountries = Object.entries(srcCount.current).sort((a,b)=>b[1]-a[1]).slice(0,5);
  const maxCountry = topCountries.length > 0 ? topCountries[0][1] : 1;

  // ─── Render ─────────────────────────────────────────────────────
  return (
    <div style={styles.container}>
      {/* Background gradient */}
      <div style={styles.bgGradient} />

      {/* Three.js Globe */}
      <div ref={mountRef} style={styles.globe} />

      {/* ─── TOP BAR ─────────────────────────────────────── */}
      <div style={styles.topBar}>
        <div style={styles.logo}>
          <span style={styles.logoDot} />
          LIVE DDoS ATTACK MAP
        </div>
        <div style={styles.statusBadge}>
          <span style={{...styles.statusDot, background: wsStatus==="live"?"#4caf50":"#ff9800"}} />
          {wsStatus === "live" ? "LIVE — Real Data" : "SIMULATED"}
        </div>
        {/* Time Filter */}
        <div style={styles.timeFilters}>
          {["live","5m","1h","24h"].map(f => (
            <button key={f} onClick={() => setTimeFilter(f)}
              style={{...styles.filterBtn, ...(timeFilter===f ? styles.filterActive : {})}}>
              {f.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {/* ─── LEFT PANEL: SOC Dashboard ───────────────────── */}
      <div style={styles.leftPanel}>
        {/* Stat Cards with Trends */}
        <div style={styles.statGrid}>
          <StatCard label="Total Attacks" value={stats.total} trend={trends.attacks} />
          <StatCard label="Bandwidth (Gbps)" value={stats.bw} trend={trends.bw} />
          <StatCard label="Active Arcs" value={stats.active} />
          <StatCard label="Top Source" value={stats.topSrc} />
        </div>

        {/* Severity Distribution */}
        <div style={styles.sectionTitle}>Severity Distribution</div>
        <div style={styles.sevBars}>
          {Object.entries(sevDist).map(([sev, count]) => (
            <div key={sev} style={styles.sevRow}>
              <span style={{...styles.sevLabel, color: getSevColor(sev).css}}>{sev.toUpperCase()}</span>
              <div style={styles.sevBarBg}>
                <div style={{...styles.sevBarFill, width: `${(count/sevTotal)*100}%`, background: getSevColor(sev).css}} />
              </div>
              <span style={styles.sevCount}>{count}</span>
            </div>
          ))}
        </div>

        {/* Top Countries */}
        <div style={styles.sectionTitle}>Top Source Countries</div>
        <div style={styles.countryBars}>
          {topCountries.map(([code, count]) => (
            <div key={code} style={styles.countryRow}>
              <span style={styles.countryCode}>{code}</span>
              <div style={styles.countryBarBg}>
                <div style={{...styles.countryBarFill, width: `${(count/maxCountry)*100}%`}} />
              </div>
              <span style={styles.countryCount}>{count}</span>
            </div>
          ))}
        </div>
      </div>

      {/* ─── RIGHT PANEL: Attack Log ─────────────────────── */}
      <div style={styles.rightPanel}>
        <div style={styles.sectionTitle}>Attack Feed ({filteredAttacks.length})</div>
        <div style={styles.attackLog}>
          {filteredAttacks.slice(0, 30).map((atk, i) => {
            const mitre = getMitre(atk.attack_type);
            const sevC = getSevColor(atk.severity);
            return (
              <div key={atk.id || i} style={styles.attackCard}>
                <div style={styles.attackHeader}>
                  <span style={{...styles.sevBadge, background: sevC.css+"22", color: sevC.css}}>
                    {sevC.label}
                  </span>
                  <span style={styles.attackType}>{atk.attack_type}</span>
                  <span style={styles.attackTime}>
                    {new Date(atk.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <div style={styles.attackDetails}>
                  <span>{atk.source?.ip || "?"} → {atk.target?.country || "?"}</span>
                  <span style={styles.mitreBadge} title={mitre.name}>
                    {mitre.id}
                  </span>
                </div>
                {atk.abuse_score > 0 && (
                  <div style={styles.abuseBar}>
                    <div style={{...styles.abuseFill, width: `${atk.abuse_score}%`, background: atk.abuse_score>70?"#f44336":atk.abuse_score>40?"#ff9800":"#4caf50"}} />
                    <span style={styles.abuseLabel}>Abuse: {atk.abuse_score}%</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* ─── BOTTOM BAR ──────────────────────────────────── */}
      <div style={styles.bottomBar}>
        <span>Pipeline: Cloudflare Radar → AbuseIPDB → GeoLite2 → ML Classifier → WebSocket → Three.js</span>
        <span>MITRE ATT&CK Mapped | SQLite Persistent | 14 References</span>
      </div>
    </div>
  );
}

// ─── Stat Card Component ──────────────────────────────────────────
function StatCard({ label, value, trend }) {
  return (
    <div style={styles.statCard}>
      <div style={styles.statLabel}>{label}</div>
      <div style={styles.statValue}>
        {typeof value === "number" ? value.toLocaleString() : value}
        {trend !== undefined && trend !== 0 && (
          <span style={{...styles.trend, color: trend>0?"#f44336":"#4caf50"}}>
            {trend > 0 ? "▲" : "▼"} {Math.abs(trend)}%
          </span>
        )}
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════
//  GLASSMORPHIC STYLES
// ═══════════════════════════════════════════════════════════════════
const glass = {
  background: "rgba(10, 15, 30, 0.75)",
  backdropFilter: "blur(12px)",
  WebkitBackdropFilter: "blur(12px)",
  border: "1px solid rgba(255,255,255,0.08)",
  borderRadius: "12px",
};

const styles = {
  container: { position:"relative", width:"100vw", height:"100vh", overflow:"hidden", background:"#020810", fontFamily:"'Inter','Segoe UI',system-ui,sans-serif", color:"#e0e6ed" },
  bgGradient: { position:"absolute", inset:0, background:"radial-gradient(ellipse at 50% 50%, rgba(10,40,80,0.4) 0%, transparent 70%)", pointerEvents:"none", zIndex:0 },
  globe: { position:"absolute", inset:0, zIndex:1 },

  // Top Bar
  topBar: { position:"absolute", top:0, left:0, right:0, zIndex:10, display:"flex", alignItems:"center", gap:"16px", padding:"12px 20px", ...glass, borderRadius:0, borderTop:"none", borderLeft:"none", borderRight:"none" },
  logo: { display:"flex", alignItems:"center", gap:"8px", fontSize:"14px", fontWeight:700, letterSpacing:"1.5px", color:"#4fc3f7" },
  logoDot: { width:"8px", height:"8px", borderRadius:"50%", background:"#4fc3f7", boxShadow:"0 0 8px #4fc3f7", animation:"pulse 2s infinite" },
  statusBadge: { display:"flex", alignItems:"center", gap:"6px", padding:"4px 12px", borderRadius:"20px", fontSize:"11px", fontWeight:600, background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.1)" },
  statusDot: { width:"6px", height:"6px", borderRadius:"50%" },
  timeFilters: { marginLeft:"auto", display:"flex", gap:"4px" },
  filterBtn: { padding:"4px 12px", borderRadius:"6px", border:"1px solid rgba(255,255,255,0.1)", background:"transparent", color:"#8899aa", fontSize:"11px", fontWeight:600, cursor:"pointer", transition:"all 0.2s" },
  filterActive: { background:"rgba(79,195,247,0.2)", color:"#4fc3f7", borderColor:"#4fc3f7" },

  // Left Panel
  leftPanel: { position:"absolute", top:"56px", left:"12px", bottom:"40px", width:"280px", zIndex:10, ...glass, padding:"14px", overflowY:"auto", display:"flex", flexDirection:"column", gap:"12px" },
  statGrid: { display:"grid", gridTemplateColumns:"1fr 1fr", gap:"8px" },
  statCard: { ...glass, padding:"10px 12px", borderRadius:"8px", background:"rgba(20,30,50,0.6)" },
  statLabel: { fontSize:"10px", color:"#667788", textTransform:"uppercase", letterSpacing:"0.5px", marginBottom:"4px" },
  statValue: { fontSize:"18px", fontWeight:700, color:"#e0e6ed", display:"flex", alignItems:"baseline", gap:"6px" },
  trend: { fontSize:"11px", fontWeight:600 },
  sectionTitle: { fontSize:"11px", color:"#667788", textTransform:"uppercase", letterSpacing:"1px", fontWeight:600, marginTop:"4px" },

  // Severity Bars
  sevBars: { display:"flex", flexDirection:"column", gap:"4px" },
  sevRow: { display:"flex", alignItems:"center", gap:"8px" },
  sevLabel: { fontSize:"10px", fontWeight:700, width:"60px", textAlign:"right" },
  sevBarBg: { flex:1, height:"6px", borderRadius:"3px", background:"rgba(255,255,255,0.05)", overflow:"hidden" },
  sevBarFill: { height:"100%", borderRadius:"3px", transition:"width 0.5s ease" },
  sevCount: { fontSize:"11px", color:"#8899aa", width:"30px", textAlign:"right" },

  // Country Bars
  countryBars: { display:"flex", flexDirection:"column", gap:"4px" },
  countryRow: { display:"flex", alignItems:"center", gap:"8px" },
  countryCode: { fontSize:"12px", fontWeight:600, width:"28px", color:"#aabbcc" },
  countryBarBg: { flex:1, height:"6px", borderRadius:"3px", background:"rgba(255,255,255,0.05)", overflow:"hidden" },
  countryBarFill: { height:"100%", borderRadius:"3px", background:"#4fc3f7", transition:"width 0.5s ease" },
  countryCount: { fontSize:"11px", color:"#8899aa", width:"30px", textAlign:"right" },

  // Right Panel
  rightPanel: { position:"absolute", top:"56px", right:"12px", bottom:"40px", width:"320px", zIndex:10, ...glass, padding:"14px", display:"flex", flexDirection:"column" },
  attackLog: { flex:1, overflowY:"auto", display:"flex", flexDirection:"column", gap:"6px", paddingRight:"4px" },
  attackCard: { ...glass, padding:"8px 10px", borderRadius:"8px", background:"rgba(20,30,50,0.5)", borderLeft:"3px solid rgba(79,195,247,0.3)" },
  attackHeader: { display:"flex", alignItems:"center", gap:"6px", marginBottom:"4px" },
  sevBadge: { padding:"1px 6px", borderRadius:"4px", fontSize:"9px", fontWeight:700, letterSpacing:"0.5px" },
  attackType: { fontSize:"12px", fontWeight:600, color:"#c0ccdd" },
  attackTime: { marginLeft:"auto", fontSize:"10px", color:"#556677" },
  attackDetails: { display:"flex", justifyContent:"space-between", alignItems:"center", fontSize:"11px", color:"#778899" },
  mitreBadge: { padding:"1px 6px", borderRadius:"4px", fontSize:"9px", fontWeight:600, background:"rgba(156,39,176,0.15)", color:"#ce93d8", cursor:"help" },
  abuseBar: { position:"relative", height:"4px", borderRadius:"2px", background:"rgba(255,255,255,0.05)", marginTop:"4px", overflow:"hidden" },
  abuseFill: { height:"100%", borderRadius:"2px", transition:"width 0.3s" },
  abuseLabel: { position:"absolute", right:0, top:"-14px", fontSize:"9px", color:"#778899" },

  // Bottom Bar
  bottomBar: { position:"absolute", bottom:0, left:0, right:0, zIndex:10, display:"flex", justifyContent:"space-between", padding:"8px 20px", fontSize:"10px", color:"#445566", ...glass, borderRadius:0, borderBottom:"none", borderLeft:"none", borderRight:"none" },
};
