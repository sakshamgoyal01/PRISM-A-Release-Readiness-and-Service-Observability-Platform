"""Choose a path on the desktop running the local PRISM server."""
import subprocess
import sys


def choose(kind):
    if kind not in ("folder", "zip", "infrastructure"):
        raise ValueError("Choose a folder or ZIP.")
    if sys.platform == "darwin":
        script = """
ObjC.import('AppKit')
function run(argv) {
    const folders = argv[0] === 'folder'
    const app = $.NSApplication.sharedApplication
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
    app.activateIgnoringOtherApps(true)
    const panel = $.NSOpenPanel.openPanel
    panel.setCanChooseDirectories(folders)
    panel.setCanChooseFiles(!folders)
    panel.setAllowsMultipleSelection(false)
    if (!folders) panel.setAllowedFileTypes($(argv[0] === 'zip' ? ['zip'] : ['json', 'yaml', 'yml']))
    panel.setPrompt('Scan')
    if (panel.runModal !== $.NSModalResponseOK) return ''
    return ObjC.unwrap(panel.URL.path)
}
"""
        command = ["/usr/bin/osascript", "-l", "JavaScript", "-e", script, kind]
    else:
        # Tk needs a main thread and its own event loop, separate from Streamlit.
        command = [sys.executable, "-m", "prism.ui.picker", kind]
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        raise OSError("Could not open the desktop picker. Use Enter a path manually below.")
    path = result.stdout.removesuffix(b"\n") if sys.platform == "darwin" else result.stdout
    return path.decode("utf-8") or None


if __name__ == "__main__":
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    try:
        if sys.argv[1] == "folder":
            selected = filedialog.askdirectory(parent=root, mustexist=True, title="Select a project folder")
        elif sys.argv[1] == "infrastructure":
            selected = filedialog.askopenfilename(parent=root, filetypes=[("Plan or manifest", "*.json *.yaml *.yml")])
        else:
            selected = filedialog.askopenfilename(parent=root, filetypes=[("ZIP archives", "*.zip")],
                                                  title="Select a project ZIP")
        sys.stdout.buffer.write(selected.encode("utf-8"))
    finally:
        root.destroy()
