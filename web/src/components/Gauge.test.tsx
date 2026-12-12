import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Gauge } from "./Gauge";

describe("Gauge", () => {
  it("draws zones, threshold ticks and the probability label", () => {
    const { container } = render(<Gauge probability={0.5} verdict="suspicious" urlOnly={false} />);
    expect(container.querySelectorAll(".gauge-tick")).toHaveLength(2);
    expect(container.querySelectorAll(".gauge-halo")).toHaveLength(1);
    expect(container.querySelectorAll(".gauge-zone")).toHaveLength(3);
    expect(container.querySelector(".gauge-label strong")?.textContent).toBe("50%");
  });
});
