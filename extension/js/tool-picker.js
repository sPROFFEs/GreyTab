const toolPicker = $('#tool-picker');
const toolSearch = $('#tool-picker-search');
const toolResults = $('#tool-picker-results');
let toolSelection = 0;
let matchingTools = [];

function selectToolResult(index) {
    toolSelection = index;
    for (const [position, row] of Array.from(toolResults.children).entries()) {
        row.setAttribute('aria-selected', String(position === index));
    }
    const row = toolResults.children[index];
    if (row) {
        toolSearch.setAttribute('aria-activedescendant', row.id);
        row.scrollIntoView({block: 'nearest'});
    } else {
        toolSearch.removeAttribute('aria-activedescendant');
    }
}

function openToolResult(entry) {
    toolPicker.close();
    entry.button.click();
    if (entry.ai) {
        const panel = $('#ai-settings-details');
        panel.open = true;
        panel.querySelector('summary').focus();
    } else {
        entry.button.focus();
    }
}

function filterWorkspaceTools() {
    const search = toolSearch.value.trim().toLowerCase();
    const tools = toolButtons.filter(button => !document.body.classList.contains('scanner-detached') || button.dataset.tab === 'autoscanner')
        .map(button => ({button, label: button.querySelector('.tab__label').textContent.trim()}));
    const settings = tools.find(entry => entry.button.dataset.tab === 'settings');
    if (settings) tools.push({button: settings.button, label: 'AI connection', ai: true});
    matchingTools = tools.filter(entry => entry.label.toLowerCase().includes(search));
    toolResults.replaceChildren(...matchingTools.map((entry, index) => {
        const row = document.createElement('button');
        row.type = 'button';
        row.id = 'tool-picker-option-' + index;
        row.tabIndex = -1;
        row.setAttribute('role', 'option');
        row.textContent = entry.label;
        row.addEventListener('click', () => openToolResult(entry));
        return row;
    }));
    $('#tool-picker-empty').hidden = matchingTools.length !== 0;
    selectToolResult(0);
}

function showToolPicker() {
    if (toolPicker.open || !$('#app-container').getClientRects().length) return;
    if (document.querySelector('.modal-overlay[style*="display: flex"]')) return;
    toolSearch.value = '';
    toolPicker.showModal();
    filterWorkspaceTools();
    toolSearch.focus();
}

$('#btn-find-tool').addEventListener('click', showToolPicker);
$('#tool-picker-close').addEventListener('click', () => toolPicker.close());
toolSearch.addEventListener('input', filterWorkspaceTools);
toolSearch.addEventListener('keydown', event => {
    const total = matchingTools.length;
    if (!total) return;
    if (event.key === 'Enter') {
        event.preventDefault();
        openToolResult(matchingTools[toolSelection]);
    } else if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
        event.preventDefault();
        selectToolResult((toolSelection + (event.key === 'ArrowDown' ? 1 : -1) + total) % total);
    }
});
document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'k'
        && $('#app-container').getClientRects().length && !document.querySelector('dialog[open]:not(#tool-picker)')) {
        event.preventDefault();
        showToolPicker();
    }
});
