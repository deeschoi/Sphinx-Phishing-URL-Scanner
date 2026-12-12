import { useEffect, useRef } from "react";
import { prefersStillness } from "../motion";

/** Decorative Lottie animation. The player loads lazily, so it stays out of the main chunk. */
export function Lottie({
  data,
  loop = false,
  className,
}: {
  data: object;
  loop?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const container = ref.current;
    // jsdom has no matchMedia (and no canvas/SVG layout): skip the player entirely.
    if (!container || typeof window.matchMedia !== "function") return;
    let anim: { destroy(): void } | undefined;
    let cancelled = false;
    void import("lottie-web/build/player/lottie_light").then(({ default: lottie }) => {
      if (cancelled) return;
      const still = prefersStillness();
      const a = lottie.loadAnimation({
        container,
        renderer: "svg",
        loop,
        autoplay: !still,
        animationData: data,
      });
      if (still) a.goToAndStop(a.totalFrames - 1, true);
      anim = a;
    })
      // Decoration only: if the player cannot start (no canvas, chunk failed), show nothing.
      .catch(() => undefined);
    return () => {
      cancelled = true;
      anim?.destroy();
    };
  }, [data, loop]);
  return <div ref={ref} className={className} aria-hidden="true" />;
}
