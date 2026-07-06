<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";

  interface Entry {
    label: string;
    detail: string;
    digest: string;
  }

  interface HashResult {
    module: string;
    algo: string;
    expected_digest: string;
    computed_digest: string;
  }

  interface HashSkipped {
    module: string;
    reason: string;
  }

  interface ModuleHashCandidates {
    module: string;
    algo: string;
    computed_digests: string[];
    computed_candidates: {
      digest: string;
      source: string;
      path: string;
    }[];
  }

  interface ModuleMeasurementAnnotation {
    digest: string;
    event_name: string;
    module: string;
    path: string;
  }

  interface ModuleXref {
    loaded_module_count: number;
    checked_loaded_count: number;
    skipped_loaded_count: number;
    measurement_count: number;
    measurement_annotations: ModuleMeasurementAnnotation[];
    measured_and_loaded: string[];
    loaded_not_measured: string[];
    measured_not_loaded: string[];
    hash_verified: HashResult[];
    loaded_not_in_ima_log: ModuleHashCandidates[];
    hash_skipped: HashSkipped[];
  }

  let entries = $state<Entry[]>([]);
  let loading = $state(true);
  let error = $state("");
  let filter = $state("");

  let xref = $state<ModuleXref | null>(null);
  let xrefLoading = $state(false);
  let xrefError = $state("");
  let copyStatus = $state("");

  onMount(async () => {
    try {
      entries = await invoke("load_ima_log");
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  });

  function matchPcr(label: string, filterNum: number): boolean {
    const m = label.match(/PCR[= ](\d+)/);
    return m ? parseInt(m[1]) === filterNum : true;
  }

  let filtered = $derived(
    filter
      ? entries.filter((e) => {
          const pcr = parseInt(filter);
          return isNaN(pcr) || matchPcr(e.label, pcr);
        })
      : entries
  );

  let annotationsByDigest = $derived(
    new Map(
      xref?.measurement_annotations.map((annotation) => [annotation.digest, annotation]) ?? []
    )
  );

  async function doXref() {
    xrefLoading = true;
    xrefError = "";
    copyStatus = "";
    try {
      xref = await invoke("cross_reference_modules");
    } catch (e) {
      xrefError = String(e);
    } finally {
      xrefLoading = false;
    }
  }

  async function copyXrefJson() {
    if (!xref) return;

    try {
      await navigator.clipboard.writeText(JSON.stringify(xref, null, 2));
      copyStatus = "Copied JSON to clipboard.";
    } catch (e) {
      copyStatus = `Copy failed: ${String(e)}`;
    }
  }

  function previewList(items: string[], limit = 8): string {
    if (items.length === 0) return "none";
    const shown = items.slice(0, limit).join(", ");
    return items.length > limit ? `${shown}, +${items.length - limit} more` : shown;
  }

  let xrefJson = $derived(xref ? JSON.stringify(xref, null, 2) : "");
</script>

<div class="flex flex-col h-full">
  <input
    type="text"
    placeholder="Filter by PCR..."
    bind:value={filter}
    class="m-3 p-2 bg-gray-800 border border-gray-600 rounded text-gray-100 placeholder-gray-500"
  />
  <div class="min-h-0 flex-1 overflow-y-auto px-3 pb-3">
    {#if loading}
      <p class="text-gray-400 text-center mt-8">Loading...</p>
    {:else if error}
      <p class="text-red-400 text-center mt-8">Error: {error}</p>
    {:else if filtered.length === 0}
      <p class="text-gray-500 text-center mt-8">No entries</p>
    {:else}
      {#each filtered as entry, i}
        {@const annotation = xref ? annotationsByDigest.get(entry.digest) : undefined}
        {@const bufferLoad = entry.label.includes('module-load buffer')}
        {@const displayLabel = bufferLoad && annotation ? `${entry.label} · ${annotation.module}` : entry.label}
        <div
          class="rounded p-3 mb-2 border
            {annotation
              ? bufferLoad
                ? 'border-fuchsia-500 bg-fuchsia-950/20 ring-1 ring-fuchsia-500/30'
                : 'border-purple-700 bg-purple-950/20'
              : 'border-gray-700 bg-gray-800'}"
        >
          <div class="flex flex-wrap items-center gap-2">
            <p class="text-sm font-medium {annotation ? 'text-fuchsia-200' : 'text-blue-300'}">{i} - {displayLabel}</p>
            {#if bufferLoad}
              {#if annotation}
                <span class="rounded-full border border-fuchsia-500/50 bg-fuchsia-950/40 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-fuchsia-200">
                  Module: {annotation.module}
                </span>
                <span class="rounded-full border border-fuchsia-500/40 bg-fuchsia-950/30 px-2 py-0.5 text-[10px] tracking-wide text-fuchsia-100">
                  File: {annotation.path}
                </span>
              {:else}
                <span class="rounded-full border border-fuchsia-500/50 bg-fuchsia-950/40 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-fuchsia-200">
                  Buffer load
                </span>
              {/if}
            {/if}
          </div>

          <div class="mt-2 rounded border border-gray-600 bg-gray-950/60 p-2">
            <p class="text-[11px] font-semibold uppercase tracking-wide text-gray-400">Original log</p>
            <p class="mt-1 text-xs text-gray-300 whitespace-pre-wrap">{entry.detail}</p>
          </div>

          {#if annotation}
            <div class="mt-2 rounded border border-fuchsia-500/60 bg-fuchsia-950/35 p-2 text-xs text-fuchsia-50">
              <p class="font-semibold text-fuchsia-200">Added by SecureBoot Toolbox</p>
              <p class="mt-1 break-all text-fuchsia-100">Module: {annotation.module}</p>
              <p class="mt-1 break-all text-fuchsia-100">File: {annotation.path}</p>
            </div>
          {/if}
        </div>
      {/each}
    {/if}
  </div>

  <div class="relative max-h-[38vh] shrink-0 overflow-y-auto border-t border-gray-700 bg-gray-800/95 p-3" aria-busy={xrefLoading}>
    {#if xrefLoading}
      <div class="absolute inset-0 z-10 flex items-center justify-center bg-gray-950/70 backdrop-blur-sm">
        <div class="rounded-lg border border-purple-500/30 bg-gray-900 px-4 py-3 shadow-xl shadow-black/30">
          <div class="mx-auto h-9 w-9 animate-spin rounded-full border-4 border-purple-400 border-t-transparent"></div>
          <p class="mt-3 text-sm font-medium text-purple-100">Calculating module hashes...</p>
          <p class="mt-1 text-xs text-gray-400">Reusing cached results when possible.</p>
        </div>
      </div>
    {/if}

    <button
      onclick={doXref}
      disabled={xrefLoading}
      class="w-full py-2 rounded font-medium transition-colors
        {xrefLoading
          ? 'bg-purple-800 text-purple-300 cursor-not-allowed'
          : 'bg-purple-700 hover:bg-purple-600 text-white'}"
    >
      {xrefLoading ? "Cross-referencing..." : "Cross-Reference with Kernel Modules"}
    </button>

    {#if xrefError}
      <p class="text-sm text-red-400 mt-2">{xrefError}</p>
    {/if}

    {#if xref}
      <div class="mt-3 space-y-2 text-sm">
        <div class="rounded border border-purple-700/50 bg-purple-950/30 p-2 text-xs text-purple-100">
          Checked {xref.checked_loaded_count} of {xref.loaded_module_count} loaded modules against {xref.measurement_count} module measurements.
          {#if xref.skipped_loaded_count > 0}
            <span class="text-yellow-200">Skipped {xref.skipped_loaded_count}; open Hash Verification for reasons.</span>
          {:else}
            <span class="text-green-200">No loaded modules were skipped.</span>
          {/if}
        </div>
        <div class="grid grid-cols-3 gap-2 text-center">
          <div class="rounded border border-green-700/50 bg-green-950/30 p-2">
            <p class="text-lg font-semibold text-green-300">{xref.measured_and_loaded.length}</p>
            <p class="text-xs text-green-100">Measured & Loaded</p>
          </div>
          <div class="rounded border border-red-700/50 bg-red-950/30 p-2">
            <p class="text-lg font-semibold text-red-300">{xref.loaded_not_measured.length}</p>
            <p class="text-xs text-red-100">Not in IMA Log</p>
          </div>
          <div class="rounded border border-yellow-700/50 bg-yellow-950/30 p-2">
            <p class="text-lg font-semibold text-yellow-300">{xref.measured_not_loaded.length}</p>
            <p class="text-xs text-yellow-100">Not Loaded</p>
          </div>
        </div>

        <details class="rounded border border-gray-700 bg-gray-900/70 p-2">
          <summary class="cursor-pointer text-xs font-semibold text-gray-200">Module Lists</summary>
          <div class="mt-2 grid gap-2 text-xs md:grid-cols-3">
            <div class="rounded bg-gray-950/70 p-2">
              <p class="mb-1 font-semibold text-green-300">Measured & Loaded</p>
              <div class="max-h-40 space-y-1 overflow-y-auto pr-1 text-gray-300">
                {#if xref.measured_and_loaded.length === 0}
                  <p class="text-gray-500">none</p>
                {:else}
                  {#each xref.measured_and_loaded as module}
                    <p class="rounded bg-green-950/30 px-2 py-1">{module}</p>
                  {/each}
                {/if}
              </div>
            </div>
            <div class="rounded bg-gray-950/70 p-2">
              <p class="mb-1 font-semibold text-red-300">Loaded but Not in IMA Log</p>
              <div class="max-h-40 space-y-1 overflow-y-auto pr-1 text-gray-300">
                {#if xref.loaded_not_measured.length === 0}
                  <p class="text-gray-500">none</p>
                {:else}
                  {#each xref.loaded_not_measured as module}
                    <p class="rounded bg-red-950/30 px-2 py-1">{module}</p>
                  {/each}
                {/if}
              </div>
            </div>
            <div class="rounded bg-gray-950/70 p-2">
              <p class="mb-1 font-semibold text-yellow-300">Measured but Not Loaded</p>
              <div class="max-h-40 space-y-1 overflow-y-auto pr-1 text-gray-300">
                {#if xref.measured_not_loaded.length === 0}
                  <p class="text-gray-500">none</p>
                {:else}
                  {#each xref.measured_not_loaded as module}
                    <p class="rounded bg-yellow-950/30 px-2 py-1 break-all">{module}</p>
                  {/each}
                {/if}
              </div>
            </div>
          </div>
        </details>

        <details class="rounded border border-gray-700 bg-gray-900/70 p-2">
          <summary class="cursor-pointer text-xs font-semibold text-emerald-200">Hash Verification</summary>
          <div class="mt-2 max-h-36 space-y-2 overflow-y-auto pr-1 text-xs">
            <p class="text-emerald-400">Verified: {previewList(xref.hash_verified.map(h => h.module))}</p>
            <p class="text-red-400">
              Not in IMA log: {previewList(xref.loaded_not_in_ima_log.map(h => `${h.module} (${h.computed_digests.map(d => `${d.slice(0,16)}...`).join(" / ")})`), 4)}
            </p>
            <p class="text-gray-400">Skipped: {previewList(xref.hash_skipped.map(s => `${s.module} (${s.reason})`), 4)}</p>
          </div>
        </details>

        <details class="rounded border border-gray-700 bg-gray-900/70 p-2">
          <summary class="cursor-pointer text-xs font-semibold text-sky-200">Raw JSON</summary>
          <div class="mt-2 flex items-center justify-end">
            <button
              onclick={copyXrefJson}
              class="rounded bg-sky-700 px-3 py-1 text-xs font-medium text-white hover:bg-sky-600"
            >
              Copy JSON
            </button>
          </div>
          <textarea
            readonly
            rows="5"
            class="mt-2 w-full rounded border border-gray-600 bg-gray-950 p-2 font-mono text-xs text-gray-200"
            value={xrefJson}
          ></textarea>
          {#if copyStatus}
            <p class="mt-1 text-xs text-gray-400">{copyStatus}</p>
          {/if}
        </details>
      </div>
    {/if}
  </div>
</div>
