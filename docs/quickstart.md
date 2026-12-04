# Quick Start (Windows, Linux, and macOS)

This guide gets **Council SDLC** running in **local advisory mode** in under 5 minutes.

> **Advisory Notice:** Local runs are **ADVISORY** and labeled `local, advisory`. Only server/CI engine runs publish **AUTHORITATIVE** blocking gates.

## 1. Prerequisites

- **Python 3.12+**
- **Node.js 22+** and **pnpm 9+**
- **VS Code 1.101.0+**

## 2. Install the Engine & Extension

=== "Windows (PowerShell)"

    ```powershell
    python -m pip install -e "engine[test]"
    pnpm install
    npm --prefix extension run build
    ```

=== "Linux"

    ```bash
    python3 -m pip install -e "engine[test]"
    pnpm install
    npm --prefix extension run build
    ```

=== "macOS"

    ```bash
    python3 -m pip install -e "engine[test]"
    pnpm install
    npm --prefix extension run build
    ```

To install the packaged `.vsix` into VS Code:

```bash
npm --prefix extension run package:vsix
code --install-extension extension/council-sdlc-0.1.0.vsix
```

For air-gapped Model A environments, build and install the offline bundle (includes the Python engine sidecar and catalog):

```bash
npm --prefix extension run package:offline
code --install-extension extension/council-sdlc-offline.vsix
```

## 3. Run Your First Check (Local Advisory Mode)

1. Open a trusted workspace in VS Code.
2. Confirm `sdlc.engineMode` is set to `local`.
3. Open any source file and run **SDLC: Check Current File** (`council-sdlc.checkCurrentFile`), or open Chat and ask `@sdlc /gate`.
4. Inspect findings in the **Problems** panel (`SDLC Governance`) and the **SDLC Governance** activity-bar container.
