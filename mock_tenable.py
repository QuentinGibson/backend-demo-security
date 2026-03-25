"""
Mock Tenable.sc API Server
Mimics: POST /rest/analysis  and  GET /rest/query

Authentication (Tenable.sc format):
  Header: x-apikey: accesskey=<ACCESS_KEY>; secretkey=<SECRET_KEY>;

Hard-coded credentials and expected host are defined in the CONFIG block below.
"""

import os
import time
import json
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

# ---------------------------------------------------------------------------
# CONFIG — hard-coded credentials and expected host
# ---------------------------------------------------------------------------
ALLOWED_HOST   = os.environ.get("ALLOWED_HOST", "localhost")  # override with env var
ACCESS_KEY     = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
SECRET_KEY     = "z9y8x7w6v5u4z9y8x7w6v5u4z9y8x7w6"
# ---------------------------------------------------------------------------

app = FastAPI(title="Tenable.sc Mock API", docs_url=None, redoc_url=None)

# ---------------------------------------------------------------------------
# Saved queries (what GET /rest/query returns)
# ---------------------------------------------------------------------------
SAVED_QUERIES = [
    {
        "id": "1",
        "name": "All Vulnerabilities",
        "description": "Cumulative vulnerability view across all repositories",
        "context": "",
        "status": "0",
        "createdTime": "1700000000",
        "modifiedTime": "1700000000",
        "groups": [],
        "type": "vuln",
        "tool": "vulndetails",
        "sourceType": "cumulative",
        "startOffset": "0",
        "endOffset": "50",
        "filters": [],
        "owner": {
            "id": "1",
            "username": "admin",
            "firstname": "Admin",
            "lastname": "User",
        },
        "ownerGroup": {"id": "0", "name": "Full Access"},
        "targetGroup": {"id": -1, "name": ""},
    },
    {
        "id": "2",
        "name": "Critical and High Only",
        "description": "Filter to severity 3 and 4 only",
        "context": "",
        "status": "0",
        "createdTime": "1700001000",
        "modifiedTime": "1700001000",
        "groups": [],
        "type": "vuln",
        "tool": "vulndetails",
        "sourceType": "cumulative",
        "startOffset": "0",
        "endOffset": "50",
        "filters": [
            {
                "id": "severity",
                "filterName": "severity",
                "operator": "=",
                "value": "3,4",
            }
        ],
        "owner": {
            "id": "1",
            "username": "admin",
            "firstname": "Admin",
            "lastname": "User",
        },
        "ownerGroup": {"id": "0", "name": "Full Access"},
        "targetGroup": {"id": -1, "name": ""},
    },
]

# ---------------------------------------------------------------------------
# Fake vulnerability results returned by POST /rest/analysis
# ---------------------------------------------------------------------------
VULN_RESULTS = [
    {
        "pluginID": "119500",
        "severity": {
            "id": "4",
            "name": "Critical",
            "description": "Critical Severity",
        },
        "vprScore": "6.7",
        "vprContext": json.dumps([
            {
                "id": "age_of_vuln",
                "name": "Vulnerability Age",
                "value": "60 - 180 days",
                "type": "string",
            },
            {
                "id": "cvssV3_impactScore",
                "name": "CvssV3 Impact Score",
                "value": 5.9,
                "type": "number",
            },
            {
                "id": "exploit_code_maturity",
                "name": "Exploit Code Maturity",
                "value": "Unproven",
                "type": "string",
            },
            {
                "id": "predicted_impactScore",
                "name": "Predicted Impact Score",
                "value": False,
                "type": "boolean",
            },
            {
                "id": "product_coverage",
                "name": "Product Coverage",
                "value": "Low",
                "type": "string",
            },
            {
                "id": "threat_intensity_last_28",
                "name ": "Threat Intensity",
                "value": "Low",
                "type": "string",
            },
            {
                "id": "threat_recency",
                "name": "Threat Recency",
                "value": "7 to 30 days",
                "type": "string",
            },
            {
                "id": "threat_sources_last_28",
                "name": "Threat Sources",
                "value": "Security Research",
                "type": "string",
            },
        ]),
        "epssScore": "0.08",
        "ip": "172.26.48.75",
        "uuid": "",
        "port": "8080",
        "protocol": "TCP",
        "name": "Jenkins < 2.138.4 LTS / 2.150.1 LTS / 2.154 Multiple Vulnerabilities",
        "dnsName": "",
        "macAddress": "00:50:56:be:27:da",
        "netbiosName": "TARGET\\WINDOW7X64",
        "uniqueness": "repositoryID,ip,dnsName",
        "hostUniqueness": "repositoryID,ip,dnsName",
        "family": {"id": "6", "name": "CGI abuses", "type": "active"},
        "repository": {
            "id": "516",
            "name": "repo1",
            "description": "",
            "dataFormat": "IPv4",
        },
        "pluginInfo": "119500 (8080/6) Jenkins < 2.138.4 LTS / 2.150.1 LTS / 2.154 Multiple Vulnerabilities",
    },
    {
        "pluginID": "19506",
        "severity": {"id": "0", "name": "Info", "description": "Informational"},
        "vprScore": "",
        "vprContext": "[]",
        "epssScore": "",
        "ip": "10.0.0.5",
        "uuid": "",
        "port": "0",
        "protocol": "TCP",
        "name": "Nessus Scan Information",
        "dnsName": "web-server-01.local",
        "macAddress": "00:1A:2B:3C:4D:5E",
        "netbiosName": "",
        "uniqueness": "repositoryID,ip,dnsName",
        "hostUniqueness": "repositoryID,ip,dnsName",
        "family": {"id": "0", "name": "General", "type": "active"},
        "repository": {
            "id": "516",
            "name": "repo1",
            "description": "",
            "dataFormat": "IPv4",
        },
        "pluginInfo": "19506 (0/0) Nessus Scan Information",
    },
    {
        "pluginID": "108814",
        "severity": {"id": "3", "name": "High", "description": "High Severity"},
        "vprScore": "7.4",
        "vprContext": "[]",
        "epssScore": "0.97",
        "ip": "10.0.0.6",
        "uuid": "",
        "port": "8443",
        "protocol": "TCP",
        "name": "Apache Struts 2 RCE",
        "dnsName": "app-server-01.local",
        "macAddress": "00:1A:2B:3C:4D:5F",
        "netbiosName": "",
        "uniqueness": "repositoryID,ip,dnsName",
        "hostUniqueness": "repositoryID,ip,dnsName",
        "family": {"id": "6", "name": "CGI abuses", "type": "active"},
        "repository": {
            "id": "516",
            "name": "repo1",
            "description": "",
            "dataFormat": "IPv4",
        },
        "pluginInfo": "108814 (8443/6) Apache Struts 2 RCE",
    },
]


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def _ts() -> int:
    return int(time.time())


def _error(code: int, msg: str, http_status: int = 400):
    return JSONResponse(
        status_code=http_status,
        content={
            "type": "regular",
            "response": {},
            "error_code": code,
            "error_msg": msg,
            "warnings": [],
            "timestamp": _ts(),
        },
    )


def _verify_auth(request: Request):
    """
    Tenable.sc uses:  x-apikey: accesskey=<KEY>; secretkey=<KEY>;
    Also validates the Host header against ALLOWED_HOST.
    """
    # --- host check ---
    host = request.headers.get("host", "").split(":")[0]
    if host != ALLOWED_HOST:
        raise HTTPException(
            status_code=403,
            detail=f"Host '{host}' is not allowed. Expected '{ALLOWED_HOST}'.",
        )

    # --- api key check ---
    raw = request.headers.get("x-apikey", "")
    if not raw:
        raise HTTPException(status_code=403, detail="Missing x-apikey header.")

    # Parse "accesskey=VALUE; secretkey=VALUE;"
    parts = {}
    for segment in raw.replace(" ", "").rstrip(";").split(";"):
        if "=" in segment:
            k, v = segment.split("=", 1)
            parts[k.lower()] = v

    if parts.get("accesskey") != ACCESS_KEY:
        raise HTTPException(status_code=403, detail="Invalid accesskey.")
    if parts.get("secretkey") != SECRET_KEY:
        raise HTTPException(status_code=403, detail="Invalid secretkey.")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/rest/query")
async def get_queries(request: Request):
    """Return all saved queries (manageable + usable)."""
    _verify_auth(request)
    return {
        "type": "regular",
        "response": {
            "manageable": SAVED_QUERIES,
            "usable": SAVED_QUERIES,
        },
        "error_code": 0,
        "error_msg": "",
        "warnings": [],
        "timestamp": _ts(),
    }


@app.get("/rest/query/{query_id}")
async def get_query_by_id(query_id: str, request: Request):
    """Return a single saved query by ID."""
    _verify_auth(request)
    for q in SAVED_QUERIES:
        if q["id"] == query_id:
            return {
                "type": "regular",
                "response": q,
                "error_code": 0,
                "error_msg": "",
                "warnings": [],
                "timestamp": _ts(),
            }
    return _error(14, f"Query ID '{query_id}' not found.", 404)


@app.post("/rest/analysis")
async def post_analysis(request: Request):
    """
    Accepts a Tenable.sc analysis request body, returns fake vulnerability results.

    Expected body shape:
    {
        "type": "vuln",
        "query": { "tool": "vulndetails", "type": "vuln", ... },
        "sourceType": "cumulative",
        "sortField": "severity",
        "sortDir": "desc",
        "startOffset": 0,
        "endOffset": 50
    }
    """
    _verify_auth(request)

    try:
        body = await request.json()
    except Exception:
        return _error(1, "Invalid JSON body.")

    # Basic validation — must have a query object
    query = body.get("query")
    if not query:
        return _error(4, "Request body must include a 'query' object.")

    start = int(body.get("startOffset", 0))
    end   = int(body.get("endOffset", 50))

    # Slice results to honour offset window
    page = VULN_RESULTS[start:end]

    return {
        "type": "regular",
        "response": {
            "totalRecords": str(len(VULN_RESULTS)),
            "returnedRecords": len(page),
            "startOffset": str(start),
            "endOffset": str(end),
            "matchingDataElementCount": str(len(VULN_RESULTS)),
            "results": page,
        },
        "error_code": 0,
        "error_msg": "",
        "warnings": [],
        "timestamp": _ts(),
    }


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("mock_tenable:app", host="0.0.0.0", port=8443, reload=False)
