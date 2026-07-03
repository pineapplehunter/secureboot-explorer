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

  let nonce = $state("");
  let alg = $state("sha256");
  let keyType = $state("rsa2048");
  let quoteResult = $state("");
  let quoteError = $state("");
  let quoteLoading = $state(false);
  let akResult = $state("");
  let akError = $state("");
  let akLoading = $state(false);
  let ekResult = $state("");
  let ekError = $state("");
  let ekLoading = $state(false);

  const algs = ["sha256", "sha1", "sha384", "sha512", "sm3_256"];
  const keyTypes = ["rsa2048", "rsa3072", "rsa4096", "ecc256", "ecc384", "ecc521"];

  onMount(async () => {
    try {
      entries = await invoke("read_tpm_pcrs");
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

  async function doQuote() {
    quoteLoading = true;
    quoteResult = "";
    quoteError = "";
    try {
      quoteResult = await invoke("create_tpm_quote", {
        nonce,
        alg,
        keyType,
      });
    } catch (e) {
      quoteError = String(e);
    } finally {
      quoteLoading = false;
    }
  }

  async function doSaveAk() {
    akLoading = true;
    akResult = "";
    akError = "";
    try {
      akResult = await invoke("save_ak", { keyType });
    } catch (e) {
      akError = String(e);
    } finally {
      akLoading = false;
    }
  }

  async function doReadEkCert() {
    ekLoading = true;
    ekResult = "";
    ekError = "";
    try {
      ekResult = await invoke("read_ek_cert");
    } catch (e) {
      ekError = String(e);
    } finally {
      ekLoading = false;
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
      {#each filtered as entry}
        <div class="bg-gray-800 rounded p-3 mb-2 border border-gray-700">
          <p class="text-sm font-medium text-blue-300">{entry.label}</p>
          <p class="text-xs text-gray-400 mt-1 whitespace-pre-wrap">{entry.detail}</p>
        </div>
      {/each}
    {/if}
  </div>

  <div class="border-t border-gray-700 p-3 space-y-2 bg-gray-800/80">
    <input
      type="text"
      placeholder="Nonce (hex, 16 bytes)"
      bind:value={nonce}
      class="w-full p-2 bg-gray-800 border border-gray-600 rounded text-gray-100 placeholder-gray-500"
    />

    <select bind:value={alg} class="w-full p-2 bg-gray-800 border border-gray-600 rounded text-gray-100">
      {#each algs as a}
        <option value={a}>{a}</option>
      {/each}
    </select>

    <select bind:value={keyType} class="w-full p-2 bg-gray-800 border border-gray-600 rounded text-gray-100">
      {#each keyTypes as k}
        <option value={k}>{k}</option>
      {/each}
    </select>

    <button
      onclick={doQuote}
      disabled={quoteLoading}
      class="w-full py-2 rounded font-medium transition-colors
        {quoteLoading
          ? 'bg-blue-800 text-blue-300 cursor-not-allowed'
          : 'bg-blue-600 hover:bg-blue-500 text-white'}"
    >
      {quoteLoading ? "Generating Quote..." : "Create TPM Quote"}
    </button>
    {#if quoteResult}
      <pre class="text-xs text-green-400 bg-gray-900 rounded p-2 overflow-x-auto">{quoteResult}</pre>
    {/if}
    {#if quoteError}
      <p class="text-sm text-red-400">{quoteError}</p>
    {/if}

    <button
      onclick={doSaveAk}
      disabled={akLoading}
      class="w-full py-2 rounded font-medium transition-colors
        {akLoading
          ? 'bg-gray-700 text-gray-500 cursor-not-allowed'
          : 'bg-gray-700 hover:bg-gray-600 text-gray-200'}"
    >
      {akLoading ? "Saving AK..." : "Save Attestation Key (AK)"}
    </button>
    {#if akResult}
      <pre class="text-xs text-green-400 bg-gray-900 rounded p-2">{akResult}</pre>
    {/if}
    {#if akError}
      <p class="text-sm text-red-400">{akError}</p>
    {/if}

    <button
      onclick={doReadEkCert}
      disabled={ekLoading}
      class="w-full py-2 rounded font-medium transition-colors
        {ekLoading
          ? 'bg-gray-700 text-gray-500 cursor-not-allowed'
          : 'bg-gray-700 hover:bg-gray-600 text-gray-200'}"
    >
      {ekLoading ? "Reading EK Cert..." : "Read EK Certificate"}
    </button>
    {#if ekResult}
      <pre class="text-xs text-green-400 bg-gray-900 rounded p-2 overflow-x-auto">{ekResult}</pre>
    {/if}
    {#if ekError}
      <p class="text-sm text-red-400">{ekError}</p>
    {/if}
  </div>
</div>
