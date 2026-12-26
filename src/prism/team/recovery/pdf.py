"""Portable printable report with its exact structured revision attached as report.json."""
import json
import textwrap

from .orders import encoded


def render(r):
    def ascii_text(value):
        return str(value).encode("ascii","backslashreplace").decode()
    lines=["PRISM recovery report",f"{r['type']} {r['id']}   revision {r['revision']}",
           f"Project {r['workspace']}/{r['project']}   operator {r['operator']}",
           f"Plan {r['plan']['workload']} v{r['plan']['version']}   approver {r['plan']['approver']}",
           f"Plan SHA-256 {r['plan_sha256']}",f"Incident {r['incident'] or 'none'}",
           f"Reviewer {r['reviewer'] or 'pending'}   handback {r['handback']}   reviewed {r['reviewed_at'] or '-'}"]
    for k in ("rto","rpo"):
        o=r[k]
        value="unverified" if o["observed_minutes"] is None else f"{o['observed_minutes']:g} min"
        lines.append(f"{k.upper()}   observed {value}   target {o['target_minutes']} min   {o['outcome']}")
    lines+=["Simulated UTC timeline",*["  "+k+"   "+str(v) for k,v in r["simulated"].items()],
            "Actual restore and application validation"]
    for k,v in r["execution"].items():
        lines.append(k+"   "+json.dumps(v,ensure_ascii=True))
    lines += ["Corrective action   "+json.dumps(r["corrective_action"]),"Retest of   "+str(r["retest_of"]),
              "Approved plan",json.dumps(r["plan"],sort_keys=True),"Full structured revision attached as report.json."]
    wrapped=[line for raw in lines for line in textwrap.wrap(ascii_text(raw),94)]
    pages=[wrapped[i:i+52] for i in range(0,len(wrapped),52)]
    attachment=encoded(r)
    def stream(dictionary,data):
        return b"<< "+dictionary+b" /Length "+str(len(data)).encode()+b" >>\nstream\n"+data+b"\nendstream"
    objs=[b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(report.json) 5 0 R] >> >> >>",
          ("<< /Type /Pages /Count %d /Kids [%s] >>"%(len(pages)," ".join(f"{6+i*2} 0 R" for i in range(len(pages))))).encode(),
          b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",stream(b"/Type /EmbeddedFile /Subtype /application#2Fjson",attachment),
          b"<< /Type /Filespec /F (report.json) /EF << /F 4 0 R >> >>"]
    for i,lines in enumerate(pages):
        cmds=["BT /F1 9 Tf 13 TL 40 750 Td"]
        for line in lines:
            escaped=line.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")
            cmds.append(f"({escaped}) Tj T*")
        cmds.append("ET")
        objs.extend([(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> "
                      f"/Contents {7+2*i} 0 R >>").encode(),stream(b"","\n".join(cmds).encode())])
    output=bytearray(b"%PDF-1.7\n")
    offsets=[0]
    for i,obj in enumerate(objs,1):
        offsets.append(len(output))
        output.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    start=len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(output)
