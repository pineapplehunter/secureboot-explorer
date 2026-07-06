{ moduleWithSystem, ... }:
let
  daemonModule =
    { config, ... }:
    let
      persystem-config = config;
    in
    {
      lib,
      config,
      ...
    }:
    let
      cfg = config.services.secureboot-explorer-daemon;
    in
    {
      options.services.secureboot-explorer-daemon = {
        enable = lib.mkEnableOption "SecureBoot Explorer D-Bus daemon";

        biosEventLogSource = lib.mkOption {
          type = lib.types.nullOr lib.types.path;
          default = null;
          description = "Optional fallback BIOS event log file exposed to the daemon at /etc/secureboot-explorer/binary_bios_measurements.";
        };

        package = lib.mkOption {
          type = lib.types.package;
          default = persystem-config.packages.secureboot-explorer-daemon;
          description = "SecureBoot Explorer daemon package to activate over D-Bus.";
        };
      };

      config = lib.mkIf cfg.enable {
        services.dbus.packages = [ cfg.package ];
        environment.systemPackages = [ cfg.package ];
        environment.etc = lib.mkIf (cfg.biosEventLogSource != null) {
          "secureboot-explorer/binary_bios_measurements".source = cfg.biosEventLogSource;
        };
      };
    };
in
{
  flake.nixosModules.secureboot-explorer-daemon = moduleWithSystem daemonModule;
}
