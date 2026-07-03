<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";

  let {
    activeTab,
    ontabchange,
  }: {
    activeTab: string;
    ontabchange: (tab: string) => void;
  } = $props();

  const tabs = [
    { id: "uefi", label: "UEFI Event Log" },
    { id: "ima", label: "Linux IMA Log" },
    { id: "tpm", label: "TPM" },
  ];
</script>

<nav class="w-56 bg-gray-800 border-r border-gray-700 flex flex-col py-4 shrink-0">
  <div class="px-4 pb-4 mb-2 border-b border-gray-700">
    <h1 class="text-lg font-bold text-blue-400">SecureBoot Toolbox</h1>
  </div>
  {#each tabs as tab}
    <button
      class="text-left px-4 py-2.5 mx-2 rounded-md transition-colors
        {activeTab === tab.id
          ? 'bg-blue-600 text-white'
          : 'text-gray-300 hover:bg-gray-700 hover:text-white'}"
      onclick={() => ontabchange(tab.id)}
    >
      {tab.label}
    </button>
  {/each}
</nav>
