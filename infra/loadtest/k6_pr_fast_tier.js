import http from "k6/http";
import { check } from "k6";

export const options = {
  vus: 100,
  iterations: 100,
  thresholds: {
    http_req_duration: ["p(95)<500"],
    http_req_failed: ["rate<0.01"]
  }
};

const BASE_URL = __ENV.SDLC_ENGINE_URL || "http://127.0.0.1:8000";
const TOKEN = __ENV.SDLC_AUTH_TOKEN || "sdlc-dev-token";

export default function () {
  const payload = JSON.stringify({
    file_path: "src/example.py",
    content: "# @req REQ-004\ndef add(a: int, b: int) -> int:\n    return a + b\n"
  });
  const res = http.post(`${BASE_URL}/v1/analysis/file`, payload, {
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${TOKEN}`
    }
  });
  check(res, {
    "status is 200": (r) => r.status === 200,
    "has traceparent": (r) => Boolean(r.headers["Traceparent"] || r.headers["traceparent"])
  });
}
