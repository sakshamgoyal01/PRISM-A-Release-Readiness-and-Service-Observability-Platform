"""Scoped stand-in for production operational evidence; clock controlled by the caller."""
import json
from datetime import timedelta
from urllib.parse import parse_qs,urlsplit
from phase4_fixture import FIXTURES
from prism.team.monitoring import utc

BACKUPS=json.loads((FIXTURES/"phase7/backup.json").read_bytes())
NOW=utc("2027-01-02T02:15:00Z")


class Gateway:
    def __init__(self):
        self.calls=[]
        self.mode="broken"
        self.now=NOW
        self.failed=set()
        self.stale=set()

    def get(self,url,s):
        q={k:v[0] for k,v in parse_qs(urlsplit(url).query).items()}
        assert urlsplit(url).path=="/v1/operations"
        self.calls.append(s["id"])
        if s["id"] in self.failed:
            raise TimeoutError()
        kind=q["kind"]
        until=utc(q["until"])
        since=utc(q["since"])
        observed=until-timedelta(minutes=10) if s["id"] in self.stale else until
        data=dict(scope={k:q[k] for k in ("service","environment","resource","digest")},kind=kind,
                  complete=True,start=min(observed,since).isoformat(),end=observed.isoformat(),observed_at=observed.isoformat())
        if kind=="backup":
            deadline=since+timedelta(hours=int(s["deadline"][:2]),minutes=int(s["deadline"][3:]))
            completion=deadline-timedelta(minutes=2)
            output=completion-timedelta(minutes=1)
            if self.mode=="broken":
                if s["id"]=="orders-history":
                    completion=output=None
                else:
                    output=deadline-timedelta(days=1)
            elif self.mode=="recovery":
                completion=observed-timedelta(seconds=30)
                output=completion
            data.update(expected_run=deadline.date().isoformat(),completed=completion.isoformat() if completion else None,
                        output=output.isoformat() if output else None)
        elif kind in ("objective","capacity"):
            data["buckets"]=[]
            for i in range(s["buckets"]):
                bucket=dict(end=(since+timedelta(minutes=(i+1)*s["bucket_minutes"])).isoformat())
                if kind=="capacity":
                    bucket["value"]=10+i
                else:
                    bucket.update(successful=2450,eligible=2500)
                    if self.mode=="zero":
                        bucket.update(successful=0,eligible=0)
                data["buckets"].append(bucket)
            if self.mode=="sparse":
                data["buckets"]=data["buckets"][:1]
        else:
            from prism.team.sre import SIGNALS
            name,unit=SIGNALS[kind]
            data.update(name=name,unit=unit,value=1)
        return data
