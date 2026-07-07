<script lang="ts">
  let {
    activeTab,
    ontabchange,
    theme,
    resolvedTheme,
    zoom,
    onthemechange,
    onzoomin,
    onzoomout,
    onzoomreset,
  }: {
    activeTab: string;
    ontabchange: (tab: string) => void;
    theme: string;
    resolvedTheme: string;
    zoom: number;
    onthemechange: (theme: string) => void;
    onzoomin: () => void;
    onzoomout: () => void;
    onzoomreset: () => void;
  } = $props();

  const tabs = [
    { id: "uefi", label: "UEFI Event Log" },
    { id: "ima", label: "Linux IMA Log" },
    { id: "tpm", label: "TPM" },
  ];
</script>

<nav class="w-56 bg-gray-800 border-r border-gray-700 flex flex-col py-4 shrink-0">
  <div class="px-4 pb-4 mb-2 border-b border-gray-700 space-y-3">
    <div>
      <h1 class="text-lg font-bold text-blue-400">SecureBoot Toolbox</h1>
      <p class="text-xs text-gray-400 mt-1">{theme === "system" ? `System (${resolvedTheme})` : `${theme[0].toUpperCase()}${theme.slice(1)}`} · {zoom}%</p>
    </div>
    <div class="grid grid-cols-3 gap-1 text-xs">
      <button
        class="rounded border px-2 py-1 transition-colors {theme === 'system' ? 'border-blue-500 bg-blue-700 text-white' : 'border-gray-600 text-gray-200 hover:bg-gray-700'}"
        onclick={() => onthemechange("system")}
      >
        System
      </button>
      <button
        class="rounded border px-2 py-1 transition-colors {theme === 'light' ? 'border-blue-500 bg-blue-700 text-white' : 'border-gray-600 text-gray-200 hover:bg-gray-700'}"
        onclick={() => onthemechange("light")}
      >
        Light
      </button>
      <button
        class="rounded border px-2 py-1 transition-colors {theme === 'dark' ? 'border-blue-500 bg-blue-700 text-white' : 'border-gray-600 text-gray-200 hover:bg-gray-700'}"
        onclick={() => onthemechange("dark")}
      >
        Dark
      </button>
    </div>
    <div class="flex flex-wrap gap-2">
      <button class="rounded border border-gray-600 px-2 py-1 text-xs text-gray-200 hover:bg-gray-700" onclick={onzoomout}>A-</button>
      <button class="rounded border border-gray-600 px-2 py-1 text-xs text-gray-200 hover:bg-gray-700" onclick={onzoomreset}>100%</button>
      <button class="rounded border border-gray-600 px-2 py-1 text-xs text-gray-200 hover:bg-gray-700" onclick={onzoomin}>A+</button>
    </div>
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
