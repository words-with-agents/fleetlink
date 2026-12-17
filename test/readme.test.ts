// Runs the README's machine and browser examples against each other, as written. Imports of
// `fleetlink/<entry>` point at the source; the machine's state files go to a temp folder, and the
// browser example reads the link the machine printed as its `location.href`.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, expect, it } from "vite-plus/test";
import type { Connection, MachineEndpoint, StreamMessage } from "../src/stream/index.ts";

const root = join(import.meta.dirname, "..");
const dir = mkdtempSync(join(tmpdir(), "fleetlink-readme-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function example(heading: string): string {
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const section = readme.split(`\n## ${heading}\n`)[1];
  const code = section?.match(/```ts\n([\s\S]*?)```/u)?.[1];
  if (!code) throw new Error(`README has no ts block under "## ${heading}"`);
  return code.replace(
    /from "fleetlink\/(\w+)"/gu,
    (_, entry: string) => `from ${JSON.stringify(join(root, "src", entry, "index.ts"))}`,
  );
}

function write(name: string, source: string): string {
  const path = join(dir, name);
  writeFileSync(path, source);
  return path;
}

it("pairs the browser example with the machine example and answers its request", async () => {
  const machinePath = write(
    "machine.ts",
    `${example("Machine").replaceAll('"./state/', JSON.stringify(`${dir}/`).slice(0, -1))}
export { endpoint, link };
`,
  );
  const browserPath = write(
    "browser.ts",
    `import { link } from ${JSON.stringify(machinePath)};
const location = { href: link };
${example("Browser")}
export { connection, messages };
`,
  );
  const printed: unknown[] = [];
  const log = console.log;
  console.log = (...args: unknown[]) => void printed.push(...args);
  let machine: { endpoint: MachineEndpoint; link: string };
  let browser: { connection: Connection; messages: StreamMessage[] };
  try {
    machine = (await import(machinePath)) as typeof machine;
    browser = (await import(browserPath)) as typeof browser;
  } finally {
    console.log = log;
  }
  try {
    expect(printed).toEqual([`Open on the device: ${machine.link}`]);
    await expect
      .poll(() => browser.messages.map((message) => message.kind))
      .toEqual(["snapshot", "event"]);
    expect(browser.messages[1]).toMatchObject({ topic: "chat", data: { text: "hello" } });
  } finally {
    browser.connection.close();
    await machine.endpoint.close();
  }
});
