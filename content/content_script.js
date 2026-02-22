// Content Script

function scanDOM() {
    const html = document.documentElement.outerHTML;

    // 1. Check hidden elements
    const hiddenElements = [];
    document.querySelectorAll('*').forEach(el => {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden' || el.type === 'hidden') {
            hiddenElements.push({
                tag: el.tagName,
                id: el.id,
                class: el.className,
                content: el.textContent.substring(0, 50)
            });
        }
    });

    // 2. Extract Comments
    const comments = [];
    try {
        const iterator = document.createNodeIterator(document.documentElement, NodeFilter.SHOW_COMMENT);
        let currentNode;
        while (currentNode = iterator.nextNode()) {
            comments.push(currentNode.nodeValue.trim());
        }
    } catch (e) {
        // Ignore comment extraction errors
    }

    // 3. Extract scripts
    const scripts = Array.from(document.scripts).map(s => s.src || 'inline');

    return {
        htmlPreview: html.substring(0, 1000) + '...',
        fullHTML: html,
        hiddenElements,
        comments,
        scripts
    };
}

function scanStorage() {
    return {
        localStorage: { ...localStorage },
        sessionStorage: { ...sessionStorage },
        cookies: document.cookie
    };
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'SCAN_PAGE') {
        try {
            const domData = scanDOM();
            const storageData = scanStorage();
            sendResponse({ status: 'success', data: { dom: domData, storage: storageData } });
        } catch (e) {
            sendResponse({ status: 'error', message: e.toString() });
        }
    }
    return true; // Keep channel open for async response
});
