// Background Service Worker

// Listen for connections from DevTools
chrome.runtime.onConnect.addListener((port) => {
    if (port.name.startsWith('ctf-devtools-')) {
        const tabId = parseInt(port.name.split('-')[2]);
        console.log(`DevTools connected for tab: ${tabId}`);

        port.onMessage.addListener((msg) => {
            // Relay messages to Content Script
            if (msg.tabId && msg.action) {
                chrome.tabs.sendMessage(msg.tabId, msg);
            }
        });

        port.onDisconnect.addListener(() => {
            console.log(`DevTools disconnected for tab: ${tabId}`);
        });
    }
});

// Listen for messages from Content Script and relay to DevTools (if needed)
// In many cases, Content Script can't directly talk to DevTools, so we relay results.
// However, strictly speaking, `chrome.runtime.sendMessage` broadcasts.
// A better pattern for DevTools <-> Content is usually asking the Content Script for data.
