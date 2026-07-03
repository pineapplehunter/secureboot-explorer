<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";

  interface Entry {
    label: string;
    detail: string;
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

  interface ModuleXref {
    measured_and_loaded: string[];
    loaded_not_measured: string[];
    measured_not_loaded: string[];
    hash_verified: HashResult[];
    hash_mismatched: HashResult[];
    hash_skipped: HashSkipped[];
  }

  let entries = $state<Entry[]>([]);
  let loading = $state(true);
  let error = $state("");
  let filter = $state("");

  let xref = $state<ModuleXref | null>(null);
  let xrefLoading = $state(false);
  let xrefError = $state("");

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

  async function doXref() {
    xrefLoading = true;
    xref = null;
    xrefError = "";
    try {
      xref = await invoke("cross_reference_modules");
    } catch (e) {
      xrefError = String(e);
    } finally {
      xrefLoading = false;
    }
  }
</script>

<div class="flex flex-col h-full">
  <input
    type="text"
    placeholder="Filter by PCR..."
    bind:value={filter}
    class="m-3 p-2 bg-gray-800 border border-gray-600 rounded text-gray-100 placeholder-gray-500"
  />
  <div class="flex-1 overflow-y-auto px-3 pb-3">
    {#if loading}
      <p class="text-gray-400 text-center mt-8">Loading...</p>
    {:else if error}
      <p class="text-red-400 text-center mt-8">Error: {error}</p>
    {:else if filtered.length === 0}
      <p class="text-gray-500 text-center mt-8">No entries</p>
    {:else}
      {#each filtered as entry, i}
        <div class="bg-gray-800 rounded p-3 mb-2 border border-gray-700">
          <p class="text-sm font-medium text-blue-300">{i} - {entry.label}</p>
          <p class="text-xs text-gray-400 mt-1 whitespace-pre-wrap">{entry.detail}</p>
        </div>
      {/each}
    {/if}
  </div>

  <div class="border-t border-gray-700 p-3 bg-gray-800/80">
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
        <div>
          <p class="font-semibold text-green-400">Measured & Loaded ({xref.measured_and_loaded.length})</p>
          <p class="text-gray-300 text-xs">
            {#if xref.measured_and_loaded.length === 0}
              <span class="text-gray-500">none</span>
            {:else}
              {xref.measured_and_loaded.join(", ")}
            {/if}
          </p>
        </div>
        <div>
          <p class="font-semibold text-red-400">Loaded but Not Measured ({xref.loaded_not_measured.length})</p>
          <p class="text-gray-300 text-xs">
            {#if xref.loaded_not_measured.length === 0}
              <span class="text-gray-500">none</span>
            {:else}
              {xref.loaded_not_measured.join(", ")}
            {/if}
          </p>
        </div>
        <div>
          <p class="font-semibold text-yellow-400">Measured but Not Loaded ({xref.measured_not_loaded.length})</p>
          <p class="text-gray-300 text-xs">
            {#if xref.measured_not_loaded.length === 0}
              <span class="text-gray-500">none</span>
            {:else}
              {xref.measured_not_loaded.join(", ")}
            {/if}
          </p>
        </div>

        <div class="border-t border-gray-600 pt-2">
          <p class="font-semibold text-emerald-300">Hash Verification</p>
          {#if xref.hash_verified.length > 0}
            <p class="text-emerald-400 text-xs mt-1">
              Verified: {xref.hash_verified.map(h => h.module).join(", ")}
            </p>
          {/if}
          {#if xref.hash_mismatched.length > 0}
            <p class="text-red-400 text-xs mt-1">
              Mismatched: {xref.hash_mismatched.map(h => `${h.module} (expected ${h.expected_digest.slice(0,16)}..., got ${h.computed_digest.slice(0,16)}...)`).join(", ")}
            </p>
          {/if}
          {#if xref.hash_skipped.length > 0}
            <p class="text-gray-400 text-xs mt-1">
              Skipped: {xref.hash_skipped.map(s => `${s.module} (${s.reason})`).join(", ")}
            </p>
          {/if}
          {#if xref.hash_verified.length + xref.hash_mismatched.length + xref.hash_skipped.length === 0}
            <p class="text-gray-500 text-xs mt-1">no verification data</p>
          {/if}
        </div>
      </div>
    {/if}
  </div>
</div>
