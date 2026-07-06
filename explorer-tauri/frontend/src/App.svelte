<script lang="ts">
  import { onMount } from "svelte";
  import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
  import Sidebar from "./lib/Sidebar.svelte";
  import UefiTab from "./lib/UefiTab.svelte";
  import ImaTab from "./lib/ImaTab.svelte";
  import TpmTab from "./lib/TpmTab.svelte";

  type ThemeMode = "system" | "light" | "dark";

  let activeTab = $state("uefi");
  let theme = $state<ThemeMode>("system");
  let zoom = $state(100);
  let systemPrefersDark = $state(false);
  let hydrated = $state(false);

  let resolvedTheme = $derived(theme === "system" ? (systemPrefersDark ? "dark" : "light") : theme);

  onMount(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const storedTheme = localStorage.getItem("secureboot-toolbox-theme");
    const storedZoom = localStorage.getItem("secureboot-toolbox-zoom");

    systemPrefersDark = media.matches;

    if (storedTheme === "dark" || storedTheme === "light" || storedTheme === "system") {
      theme = storedTheme;
    }
    if (storedZoom) {
      const parsed = Number.parseInt(storedZoom, 10);
      if (!Number.isNaN(parsed)) zoom = parsed;
    }

    const onThemeChange = (event: MediaQueryListEvent) => {
      systemPrefersDark = event.matches;
    };

    media.addEventListener("change", onThemeChange);
    hydrated = true;
    return () => media.removeEventListener("change", onThemeChange);
  });

  $effect(() => {
    if (!hydrated) return;
    document.body.classList.toggle("theme-light", resolvedTheme === "light");
    document.body.classList.toggle("theme-dark", resolvedTheme === "dark");
    localStorage.setItem("secureboot-toolbox-theme", theme);
    void getCurrentWebviewWindow().setTheme(theme === "system" ? null : theme);
  });

  $effect(() => {
    if (!hydrated) return;
    localStorage.setItem("secureboot-toolbox-zoom", String(zoom));
    void getCurrentWebviewWindow().setZoom(zoom / 100);
  });

  function setTheme(nextTheme: string) {
    if (nextTheme === "system" || nextTheme === "light" || nextTheme === "dark") {
      theme = nextTheme;
    }
  }

  function zoomIn() {
    zoom = Math.min(140, zoom + 10);
  }

  function zoomOut() {
    zoom = Math.max(80, zoom - 10);
  }

  function resetZoom() {
    zoom = 100;
  }
</script>

<div class="flex h-full">
  <Sidebar
    {activeTab}
    {theme}
    {resolvedTheme}
    {zoom}
    ontabchange={(t) => (activeTab = t)}
    onthemechange={setTheme}
    onzoomin={zoomIn}
    onzoomout={zoomOut}
    onzoomreset={resetZoom}
  />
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
