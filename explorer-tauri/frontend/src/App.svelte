<script lang="ts">
  import Sidebar from "./lib/Sidebar.svelte";
  import UefiTab from "./lib/UefiTab.svelte";
  import ImaTab from "./lib/ImaTab.svelte";
  import TpmTab from "./lib/TpmTab.svelte";

  let activeTab = $state("uefi");
</script>

<div class="flex h-full">
  <Sidebar {activeTab} ontabchange={(t) => (activeTab = t)} />
  <main class="flex-1 overflow-hidden">
    {#if activeTab === "uefi"}
      <UefiTab />
    {:else if activeTab === "ima"}
      <ImaTab />
    {:else if activeTab === "tpm"}
      <TpmTab />
    {/if}
  </main>
</div>
