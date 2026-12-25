"""Tests for zeroxdate.engines.js_extract (pure-Python JS static analysis)."""

from __future__ import annotations

from tests.fixtures_secrets import FAKE_AWS_KEY_ID, FAKE_GENERIC_KEY, FAKE_JWT_SHORT
from zeroxdate.engines import js_extract
from zeroxdate.models import Confidence

# Fake secret-shaped strings are assembled at runtime (tests/fixtures_secrets.py)
# so no credential-looking literals live in the repository.
_SAMPLE_TEMPLATE = """
var API = "/api/v1";
fetch("/api/users");
axios.post('/api/orders', data);
xhr.open("GET", "/api/reports/7");
var endpoint = "/admin/config";
var url2 = "https://api.mockapp.local/v1/items";
var q = "?user_id=42&page=1";
var graphqlUrl = "/graphql";
var gql = gql`query { me { id } }`;
var ws = new WebSocket("wss://ws.example.com/live");
var key = "__FAKE_AWS_KEY__";
var jwt = "__FAKE_JWT_SHORT__";
var password = "test123";  // placeholder-ish, low entropy
var realSecret = "__FAKE_GENERIC__";
function render() {
  var input = location.hash.slice(1);
  document.getElementById("out").innerHTML = input;
}
window.addEventListener("message", function (e) { eval(e.data); });
setTimeout("doThing(" + x + ")", 100);
/*! jquery v3.6.0 */
/*! lodash 4.17.21 */
//# sourceMappingURL=app.js.map
"""

SAMPLE_JS = (_SAMPLE_TEMPLATE
             .replace("__FAKE_AWS_KEY__", FAKE_AWS_KEY_ID)
             .replace("__FAKE_JWT_SHORT__", FAKE_JWT_SHORT)
             .replace("__FAKE_GENERIC__", FAKE_GENERIC_KEY))


class TestEndpointExtraction:
    def test_finds_call_urls(self):
        eps = js_extract.extract_endpoints(SAMPLE_JS)
        assert "/api/users" in eps
        assert "/api/orders" in eps
        assert "/api/reports/7" in eps

    def test_finds_prop_urls(self):
        eps = js_extract.extract_endpoints(SAMPLE_JS)
        assert "/admin/config" in eps

    def test_filters_asset_urls(self):
        js = 'var x = "/logo.png"; var y = "/style.css"; var z = "/api/data";'
        eps = js_extract.extract_endpoints(js)
        assert "/api/data" in eps
        assert "/logo.png" not in eps

    def test_same_origin_absolute_urls_with_base(self):
        eps = js_extract.extract_endpoints(
            'fetch("https://mockapp.local/x"); fetch("https://other.com/y");',
            base_url="https://mockapp.local/")
        assert "https://mockapp.local/x" in eps
        assert "https://other.com/y" not in eps

    def test_params_extraction(self):
        params = js_extract.extract_params(SAMPLE_JS + '?token=abc&session_id=zzz')
        assert "user_id" in params
        assert "page" in params


class TestSecretExtraction:
    def test_aws_key_detected(self):
        secrets = js_extract.extract_secrets(f'var k = "{FAKE_AWS_KEY_ID}";')
        kinds = [s.kind for s in secrets]
        assert "aws_access_key" in kinds

    def test_jwt_detected(self):
        secrets = js_extract.extract_secrets(f'var t = "{FAKE_JWT_SHORT}";')
        assert any(s.kind == "jwt" for s in secrets)

    def test_secret_never_stored_in_clear(self):
        secret = FAKE_AWS_KEY_ID
        secrets = js_extract.extract_secrets(f'var k = "{secret}";')
        for s in secrets:
            assert secret not in s.value_redacted
            assert secret not in s.context
            assert s.value_hash

    def test_placeholders_rejected(self):
        secrets = js_extract.extract_secrets(
            f'var k = "{FAKE_AWS_KEY_ID}"; var j = "your-api-key-here";')
        aws = [s for s in secrets if s.kind == "aws_access_key"]
        assert len(aws) == 1  # only the real-looking one

    def test_low_entropy_rejected(self):
        secrets = js_extract.extract_secrets('var k = "aaaaaaaaaaaaaaaa";')
        assert not any(s.kind == "generic_assignment" for s in secrets)

    def test_private_key_detected(self):
        # PEM header assembled at runtime (no secret-shaped literals in source).
        js = "var k = '-----BEGIN RSA PRIVATE " + "KEY-----\nMIIE...';"
        secrets = js_extract.extract_secrets(js)
        assert any(s.kind == "private_key" for s in secrets)


class TestOtherExtractions:
    def test_graphql(self):
        gql = js_extract.extract_graphql(SAMPLE_JS)
        assert any("graphql" in g.lower() for g in gql)

    def test_websockets(self):
        ws = js_extract.extract_websockets(SAMPLE_JS)
        assert "wss://ws.example.com/live" in ws

    def test_sourcemaps(self):
        maps = js_extract.extract_sourcemaps(SAMPLE_JS, base_url="https://x.com/static/app.js")
        assert "https://x.com/static/app.js.map" in maps

    def test_source_sink_dom_xss(self):
        obs = js_extract.extract_source_sink(SAMPLE_JS)
        kinds = [o.kind for o in obs]
        assert "dom_xss_innerhtml" in kinds
        # eval sink present
        assert "eval" in kinds

    def test_dependencies(self):
        deps = js_extract.extract_dependencies(SAMPLE_JS)
        names = {d.name for d in deps}
        assert "jquery" in names
        assert "lodash" in names

    def test_config_objects_keys_only(self):
        js = f'var cfg = {{ apiKey: "{FAKE_AWS_KEY_ID}", baseUrl: "https://x" }};'
        keys = js_extract.extract_config_objects(js)
        assert "apiKey" in keys
        # Only key names are returned - values must never leak.
        assert FAKE_AWS_KEY_ID not in keys


class TestFullAnalysis:
    def test_analyze_js_aggregates(self):
        analysis = js_extract.analyze_js(
            SAMPLE_JS, js_url="https://x.com/app.js", local_path="js/app.js",
            base_url="https://x.com/")
        assert analysis.endpoints
        assert analysis.params
        assert analysis.secrets
        assert analysis.dependencies
        assert analysis.source_sink
        assert analysis.graphql
        assert analysis.websockets
        assert analysis.tools_used
        assert analysis.confidence in (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)

    def test_empty_js(self):
        analysis = js_extract.analyze_js("")
        assert analysis.endpoints == []
        assert analysis.secrets == []


class TestEntropy:
    def test_entropy_values(self):
        assert js_extract.shannon_entropy("") == 0.0
        assert js_extract.shannon_entropy("aaaa") == 0.0
        assert js_extract.shannon_entropy("abcdefgh") == 3.0
        assert js_extract.shannon_entropy("xK9#mP2$vL") > 3.0