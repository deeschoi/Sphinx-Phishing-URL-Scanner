import { useEffect, useRef, useState } from "react";
import {
  Box3,
  BufferGeometry,
  EdgesGeometry,
  Group,
  LineBasicMaterial,
  LineSegments,
  Material,
  Mesh,
  MeshBasicMaterial,
  PerspectiveCamera,
  Scene,
  Vector3,
  WebGLRenderer,
} from "three";
import { GLTFLoader } from "three/examples/jsm/loaders/GLTFLoader.js";
import { prefersStillness } from "../motion";
import stillUrl from "../assets/art/sphinx-still.svg";

const MODEL_URL = "/models/sphinx.glb";
const IDLE_SPEED = (Math.PI * 2) / 40; // rad/s, one turn per 40s

/** Slow-turning wireframe sphinx above the Scanner headline. */
export function SphinxScene() {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [live, setLive] = useState(false);

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas || prefersStillness()) return;

    let renderer: WebGLRenderer;
    try {
      if (!canvas.getContext("webgl2") && !canvas.getContext("webgl")) return;
      renderer = new WebGLRenderer({ canvas, alpha: true, antialias: true });
    } catch {
      return; // no WebGL: stay on the still image
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

    const accent =
      getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#d4a94a";
    const scene = new Scene();
    const camera = new PerspectiveCamera(30, 1, 0.1, 100);
    const pivot = new Group();
    scene.add(pivot);

    const disposables: { dispose(): void }[] = [];
    let raf = 0;
    let disposed = false;
    let onScreen = true;
    // Start three-quarter on: head-on, the low-poly sphinx reads as a block.
    let yaw = -0.8;
    let last = 0;

    const resize = () => {
      const w = wrap.clientWidth || 1;
      const h = wrap.clientHeight || 1;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(resize) : null;
    ro?.observe(wrap);

    const frame = (t: number) => {
      raf = 0;
      const dt = Math.min((t - (last || t)) / 1000, 0.1);
      last = t;
      yaw += IDLE_SPEED * dt;
      pivot.rotation.set(0, yaw, 0);
      renderer.render(scene, camera);
      schedule();
    };
    const schedule = () => {
      if (!raf && !disposed && onScreen && !document.hidden) raf = requestAnimationFrame(frame);
    };
    const pause = () => {
      cancelAnimationFrame(raf);
      raf = 0;
      last = 0;
    };

    const io =
      typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver(([e]) => {
            onScreen = e.isIntersecting;
            onScreen ? schedule() : pause();
          })
        : null;
    io?.observe(wrap);
    const onVis = () => (document.hidden ? pause() : schedule());
    document.addEventListener("visibilitychange", onVis);

    new GLTFLoader().load(
      MODEL_URL,
      (gltf) => {
        if (disposed) return;
        const fill = new MeshBasicMaterial({
          color: "#0a0a0b",
          polygonOffset: true,
          polygonOffsetFactor: 1,
          polygonOffsetUnits: 1,
        });
        const lineMat = new LineBasicMaterial({
          color: accent,
          transparent: true,
          opacity: 0.35,
        });
        disposables.push(fill, lineMat);
        gltf.scene.updateMatrixWorld(true);
        const meshes: Mesh[] = [];
        gltf.scene.traverse((o) => (o as Mesh).isMesh && meshes.push(o as Mesh));
        for (const m of meshes) {
          const fillMesh = new Mesh(m.geometry, fill);
          const edges = new EdgesGeometry(m.geometry as BufferGeometry, 20);
          const lines = new LineSegments(edges, lineMat);
          for (const o of [fillMesh, lines]) {
            o.applyMatrix4(m.matrixWorld);
            pivot.add(o);
          }
          disposables.push(m.geometry, edges);
          (Array.isArray(m.material) ? m.material : [m.material]).forEach((x: Material) =>
            disposables.push(x),
          );
        }
        // Frame the whole model, with a slight downward look.
        const box = new Box3().setFromObject(pivot);
        const size = box.getSize(new Vector3());
        const centre = box.getCenter(new Vector3());
        pivot.position.set(-centre.x, -centre.y, -centre.z);
        const r = Math.max(size.x, size.y, size.z) * 0.6;
        const dist = r / Math.tan((camera.fov * Math.PI) / 360);
        camera.position.set(0, dist * 0.35, dist);
        camera.lookAt(0, 0, 0);
        const holder = new Group();
        scene.remove(pivot);
        holder.add(pivot);
        scene.add(holder);
        resize();
        renderer.render(scene, camera);
        setLive(true);
        schedule();
      },
      undefined,
      () => {}, // load failed: keep the still image
    );

    return () => {
      disposed = true;
      pause();
      ro?.disconnect();
      io?.disconnect();
      document.removeEventListener("visibilitychange", onVis);
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
      setLive(false);
    };
  }, []);

  return (
    <div
      ref={wrapRef}
      className={`sphinx-scene${live ? " is-live" : ""}`}
      aria-hidden="true"
    >
      <img src={stillUrl} alt="" className="sphinx-still" />
      <canvas ref={canvasRef} className="sphinx-canvas" />
    </div>
  );
}

export default SphinxScene;
