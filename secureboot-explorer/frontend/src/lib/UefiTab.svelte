<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";

  interface Entry {
    label: string;
    detail: string;
  }

  let entries = $state<Entry[]>([]);
  let loading = $state(true);
  let error = $state("");
  let filter = $state("");

  onMount(async () => {
    try {
      entries = await invoke("load_uefi_log");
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
</div>
