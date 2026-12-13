import { useEffect, useRef, useState } from "react";
import {
  CylinderGeometry,
  EdgesGeometry,
  Group,
  LineBasicMaterial,
  LineSegments,
  Mesh,
  MeshBasicMaterial,
  PerspectiveCamera,
  Scene,
  SRGBColorSpace,
  TextureLoader,
  WebGLRenderer,
} from "three";
import { prefersStillness } from "../motion";
import coinUrl from "../assets/art/sphinx-coin.svg";

const IDLE_SPEED = (Math.PI * 2) / 14; // rad/s, one turn per 14s

/** Slow-turning coin with a sphinx on its face behind the scan bar. */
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

    const rim =
      getComputedStyle(document.documentElement).getPropertyValue("--sand").trim() || "#d6c29e";
    const scene = new Scene();
    const camera = new PerspectiveCamera(30, 1, 0.1, 100);
    const pivot = new Group();
    scene.add(pivot);

    const disposables: { dispose(): void }[] = [];
    let raf = 0;
    let disposed = false;
    let onScreen = true;
    let yaw = 0.5;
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
      yaw -= IDLE_SPEED * dt; // right edge swings toward the viewer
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
    // The scene is pinned, so watch the stage it is clipped to, not the scene itself.
    io?.observe(wrap.closest(".scan-stage") ?? wrap);
    const onVis = () => (document.hidden ? pause() : schedule());
    document.addEventListener("visibilitychange", onVis);

    new TextureLoader().load(
      coinUrl,
      (tex) => {
        if (disposed) return;
        tex.colorSpace = SRGBColorSpace;
        tex.anisotropy = renderer.capabilities.getMaxAnisotropy();
        tex.center.set(0.5, 0.5);
        tex.rotation = Math.PI / 2; // cylinder cap UVs are turned a quarter from the drawing
        const face = new MeshBasicMaterial({ map: tex, transparent: true });
        // The reverse is the obverse mirrored, so the sphinx faces the other way.
        const backTex = tex.clone();
        backTex.repeat.set(-1, 1);
        const back = new MeshBasicMaterial({ map: backTex, transparent: true });
        // Wireframe rim, like the old low-poly model: dark fill plus faint sand edges.
        const fill = new MeshBasicMaterial({
          color: "#0a0c11",
          transparent: true,
          opacity: 0.35,
          polygonOffset: true,
          polygonOffsetFactor: 1,
          polygonOffsetUnits: 1,
        });
        const lineMat = new LineBasicMaterial({ color: rim, transparent: true, opacity: 0.4 });
        const geo = new CylinderGeometry(1, 1, 0.1, 64);
        geo.rotateX(Math.PI / 2); // cap normals from +/-Y to +/-Z: face looks at the camera
        const edges = new EdgesGeometry(geo, 1);
        // Cylinder material order: side, top cap, bottom cap.
        pivot.add(new Mesh(geo, [fill, face, back]), new LineSegments(edges, lineMat));
        disposables.push(tex, backTex, back, face, fill, lineMat, geo, edges);
        camera.position.set(0, 0.2, 4.6);
        camera.lookAt(0, 0, 0);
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
      <img src={coinUrl} alt="" className="sphinx-still" />
      <canvas ref={canvasRef} className="sphinx-canvas" />
    </div>
  );
}

export default SphinxScene;
