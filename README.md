# CTF Assistant - Chrome Extension

## Overview
A custom Chrome extension designed for Web-based CTF challenges. It helps in automated analysis, flag discovery, and network inspection.

## Installation
1.  Open Chrome and navigate to `chrome://extensions`.
2.  Enable **Developer mode** (toggle in the top-right corner).
3.  Click **Load unpacked**.
4.  Select the `CTF-extension` folder on your Desktop (`c:\Users\shanj\OneDrive\Desktop\CTF-extension`).

## Usage
1.  Open the target website (the CTF challenge).
2.  Open Chrome DevTools (`F12` or `Ctrl+Shift+I`).
3.  Look for the **"CTF Assistant"** tab in the top bar of DevTools (you might need to click `>>` if you have many tabs).
4.  **Dashboard**: See a summary of findings.
5.  **DOM & Source**: Click "Scan Page" to analyze HTML, hidden elements, and comments.
6.  **Network**: Automatically captures requests. Click a row to see details.
7.  **Storage**: View Cookies, LocalStorage, and SessionStorage.
8.  **Discovery**: Click "Start Enumeration" to check for common files like `robots.txt` or `.git`.
9.  **Decoder**: Use the built-in tools to decode Base64, Hex, etc.

## Features
-   **Flag Detection**: Automatically checks for `flag{...}`, `ctf{...}`, etc.
-   **Hidden Element Scanner**: Finds `type="hidden"`, `display: none` elements.
-   **Network Monitor**: customizable view of network traffic.
-   **Safety**: Read-only operations (except for discovery scans which are simple HEAD requests).

## Structure
-   `manifest.json`: Configuration.
-   `devtools/`: UI and Logic for the DevTools panel.
-   `content/`: Script injected into the page to read DOM/Storage.
-   `background/`: Service worker.
