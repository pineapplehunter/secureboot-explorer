import { describe, expect, it } from "vitest";
import { buildDisplayEntries, matchPcr, type ImaEntry, type ModuleXrefLike } from "./ima-tab";

describe("matchPcr", () => {
  it("matches PCR labels", () => {
    expect(matchPcr("PCR=10 ima-buf", 10)).toBe(true);
    expect(matchPcr("PCR 7 ima-ng", 7)).toBe(true);
    expect(matchPcr("PCR 7 ima-ng", 8)).toBe(false);
  });
});

describe("buildDisplayEntries", () => {
  const entries: ImaEntry[] = [
    {
      label: "PCR=10 ima-buf module-load buffer BUFFER LOAD",
      detail: "one",
      digest: "ima-digest-1",
    },
    {
      label: "PCR=12 ima-ng /lib/modules/x.ko.xz",
      detail: "two",
      digest: "event-digest-2",
    },
  ];

  const xref: ModuleXrefLike = {
    measurement_annotations: [
      {
        digest: "module-hash-1",
        event_name: "init_module",
        module: "aesni_intel",
        path: "/nix/store/hash-linux-modules/lib/modules/7.1.2/kernel/crypto/aesni-intel.ko.xz",
      },
      {
        digest: "event-digest-2",
        event_name: "ima-ng",
        module: "dummy",
        path: "/lib/modules/x.ko.xz",
      },
    ],
  };

  it("uses init_module annotations for buffer-load rows", () => {
    const displayed = buildDisplayEntries(entries, xref);

    expect(displayed[0].bufferLoad).toBe(true);
    expect(displayed[0].displayLabel).toBe(
      'PCR=10 ima-buf module-load buffer "aesni_intel" (/nix/store/hash-linux-modules/lib/modules/7.1.2/kernel/crypto/aesni-intel.ko.xz)',
    );
  });

  it("matches non-buffer rows by digest", () => {
    const displayed = buildDisplayEntries(entries, xref);

    expect(displayed[1].annotation?.module).toBe("dummy");
    expect(displayed[1].displayLabel).toBe("PCR=12 ima-ng /lib/modules/x.ko.xz");
  });
});
