import { render, screen } from "@testing-library/react";
import { VERDICT_LABEL } from "../verdict";
import { VerdictBadge } from "./VerdictBadge";

describe("VerdictBadge", () => {
  it.each(Object.entries(VERDICT_LABEL))("%s shows icon and label", (verdict, label) => {
    render(<VerdictBadge verdict={verdict} />);
    const badge = screen.getByText(label);
    expect(badge.querySelector("svg.verdict-icon")).not.toBeNull();
  });

  it("unknown verdict has no icon", () => {
    const { container } = render(<VerdictBadge verdict="mystery" />);
    expect(container.querySelector("svg")).toBeNull();
    expect(container.querySelector(".badge")).not.toBeNull();
  });
});
