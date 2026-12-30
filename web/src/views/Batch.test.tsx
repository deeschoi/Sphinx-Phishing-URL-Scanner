import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as exporting from "../export";
import { Batch } from "./Batch";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("exports the verdict reason as the last CSV column", async () => {
  const job = (id: string, result: object) => ({
    job_id: id,
    status: "done",
    url: `https://${id}.example`,
    result: { final_url: `https://${id}.example`, probability: 0.02, model: "XGBoost", ...result },
  });
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () =>
          Promise.resolve(
            String(input).endsWith("/api/scan/batch")
              ? { batch_id: "b", job_ids: ["a", "old"] }
              : {
                  batch_id: "b",
                  status: "done",
                  total: 2,
                  done: 2,
                  error: 0,
                  jobs: [
                    job("a", {
                      verdict: "unverified",
                      verdict_reason: { code: "timeout", text: 'Timed out, so "unchecked".' },
                    }),
                    job("old", { verdict: "legitimate" }),
                  ],
                },
          ),
      } as Response),
    ),
  );
  const download = vi.spyOn(exporting, "downloadText").mockImplementation(() => {});
  const user = userEvent.setup();
  render(<Batch />);
  await user.type(screen.getByLabelText("One URL per line"), "https://a.example");
  await user.click(screen.getByRole("button", { name: "Scan batch" }));
  expect(await screen.findByText("can't verify")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Export CSV" }));

  const [header, first, second] = download.mock.calls[0][1].split("\n");
  expect(header.endsWith(",error,reason")).toBe(true);
  expect(first.endsWith(',done,,"Timed out, so ""unchecked""."')).toBe(true);
  expect(second.endsWith(",done,,")).toBe(true);
});
