"""Receive a browser-selected snapshot in a private, short-lived directory."""
import hmac
from pathlib import Path
from shutil import copyfileobj

from python_multipart.multipart import FormParser, parse_options_header

from prism.scan.archive import limits
from prism.team.store import Denied


def receive(env, csrf, directory):
    content_type, options = parse_options_header(env["CONTENT_TYPE"])
    boundary = options.get(b"boundary")
    if content_type != b"multipart/form-data" or not boundary or len(boundary) > 200:
        raise ValueError("Invalid upload form. Reopen Scans.")
    size = int(env.get("CONTENT_LENGTH") or 0)
    bounds = limits()
    if not 0 < size <= bounds["max_total_bytes"] + 65536:
        raise ValueError("The upload exceeds the configured snapshot size limit. Use a local path.")
    fields = {}
    source = None
    count = 0
    complete = False

    def on_field(part):
        name = part.field_name.decode()
        value = (part.value or b"").decode()
        if name == "csrf" and not hmac.compare_digest(value, csrf):
            raise Denied("Reopen the page and submit the current form.")
        fields.setdefault(name, []).append(value)

    def on_file(part):
        nonlocal source, count
        try:
            if fields.get("csrf") != [csrf]:
                raise Denied("Reopen the page and submit the current form.")
            if not part.file_name and not part.size:
                return
            kind = part.field_name.decode()
            name = part.file_name.decode()
            segments = name.split("/")
            if any(s in ("", ".", "..") for s in segments) or "\\" in name or "\x00" in name:
                raise ValueError("Invalid upload filename.")
            if kind == "folder":
                if len(segments) < 2:
                    raise ValueError("The browser did not supply folder paths. Choose a ZIP instead.")
            elif kind not in ("zip", "manifest") or len(segments) != 1:
                raise ValueError("Choose one folder, ZIP, or manifest.")
            elif Path(name).suffix.lower() not in ((".zip",) if kind == "zip" else (".json", ".yaml", ".yml")):
                raise ValueError("Choose a file of the indicated type.")
            root = directory / segments[0]
            if source is not None and (source != root or kind != "folder"):
                raise ValueError("Select only one source for this scan.")
            source = root
            count += 1
            if count > bounds["max_entries"] or part.size > (bounds["max_total_bytes"] if kind == "zip" else bounds["max_file_bytes"]):
                raise ValueError("The upload exceeds the configured file limits.")
            destination = directory.joinpath(*segments)
            destination.parent.mkdir(parents=True, exist_ok=True)
            part.file_object.seek(0)
            with destination.open("xb") as out:
                copyfileobj(part.file_object, out)
        finally:
            part.close()

    def on_end():
        nonlocal complete
        complete = True

    parser = FormParser("multipart/form-data", on_field, on_file, on_end, boundary=boundary,
                        config={"MAX_FIELD_SIZE":65536, "MAX_FIELDS":bounds["max_entries"] + 64})
    try:
        while size:
            chunk = env["wsgi.input"].read(min(size, 1 << 20))
            if not chunk:
                break
            size -= len(chunk)
            parser.write(chunk)
        parser.finalize()
    finally:
        parser.close()
    if size or not complete:
        raise ValueError("The upload was interrupted. Select the source again.")
    if fields.get("csrf") != [csrf]:
        raise Denied("Reopen the page and submit the current form.")
    if source and any(v.strip() for v in fields.get("source", [])):
        raise ValueError("Choose a device upload or enter a local path.")
    return fields, source
