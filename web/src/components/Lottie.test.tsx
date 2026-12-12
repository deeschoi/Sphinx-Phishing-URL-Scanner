import { render } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { Lottie } from "./Lottie";

const loadAnimation = vi.fn();
vi.mock("lottie-web/build/player/lottie_light", () => ({ default: { loadAnimation } }));

it("renders a hidden container and skips the player without matchMedia", async () => {
  const { container } = render(<Lottie data={{}} className="x" />);
  const el = container.firstElementChild!;
  expect(el.getAttribute("aria-hidden")).toBe("true");
  expect(el.className).toBe("x");
  await Promise.resolve();
  expect(loadAnimation).not.toHaveBeenCalled();
});
