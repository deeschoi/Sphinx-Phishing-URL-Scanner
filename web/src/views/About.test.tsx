import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { About } from "./About";

describe("About", () => {
  it("renders the background, GitHub link, primer and a link back to the Scanner", () => {
    render(
      <MemoryRouter>
        <About />
      </MemoryRouter>,
    );
    expect(screen.getByRole("heading", { name: /how sphinx reads a link/i })).toBeTruthy();
    expect(screen.getByRole("heading", { name: /background/i })).toBeTruthy();
    expect(screen.getByRole("link", { name: /github/i }).getAttribute("href")).toMatch(
      /^https:\/\/github\.com\//,
    );
    expect(screen.getByText(/what sphinx looks at/i)).toBeTruthy();
    expect(screen.getByRole("link", { name: /scan a url/i }).getAttribute("href")).toBe("/");
  });
});
