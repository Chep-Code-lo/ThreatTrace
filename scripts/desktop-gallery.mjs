// Opt-in README captures from the isolated native smoke test. Keep candidate
// images in target/ for review. The script never publishes them to docs/.
import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

export async function createGallery({
  root,
  rpc,
  evaluate,
  navigate,
  click,
  nativeDialog,
  waitFor,
  bodyHas,
  invoke,
}) {
  const directory = path.join(root, "target", "gallery");
  await mkdir(directory, { recursive: true });
  const width = 1440;
  const height = 960;
  await rpc("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: false,
  });

  async function capture(name) {
    // Keep the pointer off the content, including interactive chart tooltips.
    await rpc("Input.dispatchMouseEvent", { type: "mouseMoved", x: -1, y: -1 });
    await delay(name.startsWith("dashboard") ? 2300 : 350);
    await evaluate(`document.fonts.ready.then(() => new Promise(resolve => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)));
    }))`);
    const safe = await evaluate(String.raw`(() => {
      const text = [document.body.innerText, ...Array.from(
        document.querySelectorAll("input,textarea"), field => field.value
      )].join("\n");
      return !/\b[a-z]:[\\/]|threattrace-smoke-|\\\\[^\\]+\\/i.test(text);
    })()`);
    assert.ok(safe, `Unexpected local path in ${name}. Refusing to capture.`);
    const { data } = await rpc("Page.captureScreenshot", {
      format: "png",
      captureBeyondViewport: false,
    });
    const png = Buffer.from(data, "base64");
    assert.equal(png.readUInt32BE(16), width);
    assert.equal(png.readUInt32BE(20), height);
    await writeFile(path.join(directory, name + ".png"), png);
  }

  async function overview() {
    // The XML and EVTX fixtures use the same day. Import the JSONL sample
    // again after the restore to show both days and several log sources.
    await navigate("/imports");
    await waitFor(() => click("Select files"), "gallery file picker");
    await nativeDialog(
      "Select security log files",
      path.join(root, "test-data", "sample-events.jsonl"),
      "Open",
    );
    await waitFor(() => click("Preview & map"), "gallery field mapping");
    await waitFor(() => bodyHas("Successful local sign-in"), "gallery preview");
    await waitFor(() => click("Queue import"), "gallery import");
    const job = await waitFor(
      async () =>
        (await invoke("list_import_jobs")).find(
          (item) => item.format === "jsonl" && item.finishedAt,
        ),
      "gallery records",
    );
    assert.equal(job.status, "completed");
    assert.equal(job.imported, 4);
    await navigate("/events");
    await waitFor(
      () => bodyHas("Successful local sign-in"),
      "restored and newly imported records",
    );
    await capture("events");
    await navigate("/dashboard");
    await waitFor(
      () => bodyHas("Outbound connection blocked by policy"),
      "latest JSONL event",
    );
    await capture("dashboard");
  }

  return { capture, overview };
}
