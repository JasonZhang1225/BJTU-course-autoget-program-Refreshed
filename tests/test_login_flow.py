import asyncio
import base64
import hashlib
import importlib.util
import json
import pathlib
import ssl
import sys
import types
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]

SSO_AUTHORIZE_FIXTURE_URL = (
    "https://sso.bjtu.edu.cn/o/authorize/?response_type=code&client_id=fixture&state=1&"
    "redirect_uri=https://mis.bjtu.edu.cn/auth/ncallback/?redirect_to=/home/"
)

# 夹具密钥与 NODE_CIPHER 取自 KMP SsoSm2Test.kt（由 sso.bjtu.edu.cn 的 sm-crypto 生成）
FIXTURE_MESSAGE = "fixture-Password_123!"
FIXTURE_PRIVATE_KEY = "xvTitqraFE8IaR0A1mRBX7OD024adxJl3Z6tn7UGSlI="
FIXTURE_PUBLIC_KEY = (
    "BCNfHMe8JNA+F0xYeDk+8jpQX/u7gIRDbmOvxyzq5cUyaEGp88qjQT78wi2lAzmdPM6OVMEwDiqrRWqeeO+789s="
)
NODE_CIPHER = (
    "UIEP+/t+eev0UNqTlUNIFZzUsaqjQaWmNg7WNOVByPF2hzrndStvuEfJcFqvcv4T8E8AKLVcvt9n6tYkjPrw0kvbNI8rtpRtVfKVv8OUhOPSb0Viq61tu82u2xeJXT1QqnwnhCgIiaF/ThHqUsS2Tsnsg9rn"
)


def sso_login_page_fixture(error="null"):
    return f"""
    <html><body>
    <form method="post" id="loginForm" action="/sso/login">
        <input type="text" class="form-control" name="username">
        <input type="password" class="form-control" name="password" autocomplete="off">
        <input class="btn btn-login" type="submit" name="submit" value="登录">
        <input name="loginType" value="username_password"/>
        <input name="flowId" value="flow-fixture"/>
        <input name="client_id" value="fixture"/>
        <input name="redirect_uri" value="https://mis.bjtu.edu.cn/auth/ncallback/?redirect_to=/home/&amp;noAutoRedirect=1"/>
        <input name="response_type" value="code"/>
        <input name="scope" value=""/>
        <input name="state" value="1"/>
        <input name="captcha" value=""/>
        <input name="delegator" value=""/>
        <input type="checkbox" name="rememberMe" value="1"/>
    </form>
    <script>
    var error = {error};
    if (error) {{
        config.error = error
    }}
    var ssoConfig = {{"ucAddress":"https:\\/\\/uc.example","sm2":{{"enabled":true,"publicKey":"BCNfHMe8JNA+F0xYeDk+8jpQX\\/u7gIRDbmOvxyzq5cUyaEGp88qjQT78wi2lAzmdPM6OVMEwDiqrRWqeeO+789s="}},"challenge":"x"}};
    </script>
    </body></html>
    """.strip()


def load_login_module():
    """Load login.py without requiring OCR/websocket dependencies."""
    module_name = "login_under_test"
    spec = importlib.util.spec_from_file_location(
        module_name, ROOT / "src" / "login.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


login_module = load_login_module()


def decrypt_sm2_fixture(cipher_b64):
    cipher = base64.b64decode(cipher_b64)
    c1 = (int.from_bytes(cipher[:32], "big"), int.from_bytes(cipher[32:64], "big"))
    c3 = cipher[64:96]
    c2 = cipher[96:]
    priv = int.from_bytes(base64.b64decode(FIXTURE_PRIVATE_KEY), "big")
    shared = login_module._sm2_point_mul(c1, priv)
    x2 = shared[0].to_bytes(32, "big")
    y2 = shared[1].to_bytes(32, "big")
    mask = login_module.sm2_kdf(x2 + y2, len(c2))
    message = bytes(a ^ b for a, b in zip(c2, mask))
    assert c3 == login_module.sm3_digest(x2 + message + y2)
    return message.decode("utf-8")


class FakeWebSocket:
    closed = False

    def __init__(self):
        self.messages = []

    async def send(self, message):
        self.messages.append(json.loads(message))


class FakeResponse:
    def __init__(self, url, text="", status_code=200, headers=None):
        self.url = url
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}
        self.is_redirect = 300 <= status_code < 400 and "Location" in self.headers


class QueueSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.requests = []
        self.headers = {}
        self.cookies = types.SimpleNamespace(get_dict=lambda: {"session": "ok"})

    def get(self, url, **kwargs):
        self.requests.append(("GET", url, kwargs))
        return self._responses.pop(0)

    def post(self, url, **kwargs):
        self.requests.append(("POST", url, kwargs))
        return self._responses.pop(0)


def make_grabber(session, username="student", password="secret"):
    grabber = object.__new__(login_module.CourseGrabber)
    grabber.config = login_module.CourseConfig(
        qwen_api_key="k",
        qwen_base_url="https://example.com/v1",
        senior_check=False,
        monitor_only=False,
        course_list=["高数"],
        username=username,
        password=password,
        course_type="required",
    )
    grabber.session = session
    grabber.running = True
    grabber.username = None
    grabber.cookie = None
    grabber.last_quotas = {}
    grabber.manual_captcha_queue = asyncio.Queue()
    grabber.captcha_mode = "course"
    grabber.sso_captcha_required = False
    return grabber


class LoginFlowTests(unittest.IsolatedAsyncioTestCase):
    def test_extracts_clear_credentials_error(self):
        reason = login_module.extract_login_failure_reason(
            "<div class='alert-danger'>用户名或密码错误，请重新输入</div>"
        )
        self.assertEqual(reason, "账号或密码错误")

    def test_missing_login_redirect_raises_readable_error(self):
        response = types.SimpleNamespace(
            headers={},
            text="<div class='alert-danger'>用户名或密码错误</div>",
            status_code=200,
            url="https://cas.bjtu.edu.cn/auth/login/",
        )

        with self.assertRaisesRegex(login_module.LoginError, "账号或密码错误"):
            login_module.require_redirect_url(response, "登录")

    def test_login_failure_does_not_start_course_polling(self):
        original_config = login_module.CourseConfig
        original_grabber = login_module.CourseGrabber
        calls = []

        class FakeConfig:
            @classmethod
            def from_dict(cls, _data):
                return object()

        class FakeGrabber:
            def __init__(self, _config):
                self.running = True

            async def login(self, _send):
                calls.append("login")
                return False

            async def grab_course(self):
                calls.append("grab_course")
                raise AssertionError("course polling must not start after login failure")

            def stop(self):
                calls.append("stop")
                self.running = False

        login_module.CourseConfig = FakeConfig
        login_module.CourseGrabber = FakeGrabber
        try:
            websocket = FakeWebSocket()
            server = login_module.WebSocketServer()
            asyncio.run(server.process_message(websocket, "test-client", {}))
        finally:
            login_module.CourseConfig = original_config
            login_module.CourseGrabber = original_grabber

        self.assertEqual(calls, ["login", "stop"])
        self.assertEqual(websocket.messages[-1]["command"], "finished")

    def test_elective_redirect_is_reported_as_closed_phase(self):
        class ClosedPhaseResponse:
            status_code = 302
            url = "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/"
            text = ""
            headers = {
                "Location": "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/"
            }
            is_redirect = True

        class ClosedPhaseSession:
            def get(self, _url, **kwargs):
                self.kwargs = kwargs
                return ClosedPhaseResponse()

        grabber = object.__new__(login_module.CourseGrabber)
        grabber.config = types.SimpleNamespace(
            course_type="elective",
            course_list=["跨文化交际英语 14"],
            senior_check=False,
        )
        grabber.session = ClosedPhaseSession()

        with self.assertRaisesRegex(Exception, "当前阶段未开放任选课"):
            grabber.get_available_courses()

        self.assertFalse(grabber.session.kwargs["allow_redirects"])

    def test_sm3_matches_standard_vectors(self):
        self.assertEqual(
            login_module.sm3_digest(b"abc").hex(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        )
        self.assertEqual(
            login_module.sm3_digest(b"abcd" * 16).hex(),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        )

    def test_sm2_matches_sm_crypto_vector_and_round_trips(self):
        priv = int.from_bytes(base64.b64decode(FIXTURE_PRIVATE_KEY), "big")
        derived = login_module._sm2_point_mul(login_module._SM2_G, priv)
        expected = base64.b64decode(FIXTURE_PUBLIC_KEY)
        self.assertEqual(derived[0].to_bytes(32, "big"), expected[1:33])
        self.assertEqual(derived[1].to_bytes(32, "big"), expected[33:65])

        self.assertEqual(decrypt_sm2_fixture(NODE_CIPHER), FIXTURE_MESSAGE)

        cipher_b64 = login_module.encrypt_sso_password(
            FIXTURE_MESSAGE, FIXTURE_PUBLIC_KEY
        )
        raw = base64.b64decode(cipher_b64)
        self.assertEqual(len(raw), 64 + 32 + len(FIXTURE_MESSAGE.encode("utf-8")))
        self.assertEqual(decrypt_sm2_fixture(cipher_b64), FIXTURE_MESSAGE)

        bad_key = bytearray(expected)
        bad_key[64] ^= 1
        with self.assertRaises(ValueError):
            login_module.encrypt_sso_password(
                "x", base64.b64encode(bytes(bad_key)).decode("ascii")
            )

    def test_parse_sso_login_page_and_errors(self):
        page = login_module.parse_sso_login_page(sso_login_page_fixture())
        self.assertEqual(page["fields"]["flowId"], "flow-fixture")
        self.assertEqual(page["fields"]["loginType"], "username_password")
        self.assertEqual(
            page["fields"]["redirect_uri"],
            "https://mis.bjtu.edu.cn/auth/ncallback/?redirect_to=/home/&noAutoRedirect=1",
        )
        self.assertNotIn("rememberMe", page["fields"])
        self.assertEqual(page["sm2_public_key"], FIXTURE_PUBLIC_KEY)
        self.assertIsNone(page["error"])

        err_page = login_module.parse_sso_login_page(
            sso_login_page_fixture(
                '{"code":41100,"msg":"need captcha","data":{"captchaType":"penggle.image"}}'
            )
        )
        self.assertTrue(err_page["error"]["requires_captcha"])
        self.assertFalse(err_page["error"]["wrong_credentials"])

        with self.assertRaises(login_module.LoginError):
            login_module.parse_sso_login_page("<html></html>")

        with self.assertRaises(login_module.LoginError):
            login_module.parse_sso_login_page(
                sso_login_page_fixture().replace("flow-fixture", "")
            )

    def test_parse_sso_captcha_response_supports_bare_and_data_uri(self):
        raw = base64.b64encode(b"\x89PNG\r\n\x1a\n123").decode("ascii")
        cid, uri = login_module.parse_sso_captcha_response(
            json.dumps({"code": 20000, "data": {"captchaId": "c1", "captchaImg": raw}})
        )
        self.assertEqual(cid, "c1")
        self.assertEqual(uri, f"data:image/png;base64,{raw}")

        data_uri = f"data:image/jpeg;base64,{raw}"
        cid2, uri2 = login_module.parse_sso_captcha_response(
            json.dumps(
                {"code": 20000, "data": {"captchaId": "c2", "captchaImg": data_uri}}
            )
        )
        self.assertEqual(cid2, "c2")
        self.assertEqual(uri2, data_uri)

    def test_resolve_login_redirect_enforces_host_and_https(self):
        self.assertEqual(
            login_module.resolve_login_redirect(
                "https://mis.bjtu.edu.cn/home/", "/auth/nsso/?next=/home/"
            ),
            "https://mis.bjtu.edu.cn/auth/nsso/?next=/home/",
        )
        self.assertEqual(
            login_module.resolve_login_redirect(
                "https://sso.bjtu.edu.cn/sso/login",
                "https://mis.bjtu.edu.cn/auth/ncallback/?code=abc",
            ),
            "https://mis.bjtu.edu.cn/auth/ncallback/?code=abc",
        )
        for bad in (
            "http://mis.bjtu.edu.cn/home/",
            "https://evil.example/steal",
            "https://sso.bjtu.edu.cn:8443/o/authorize/",
            "https://mis.bjtu.edu.cn/\r\nX-Test: 1",
        ):
            with self.assertRaises(login_module.LoginError):
                login_module.resolve_login_redirect(
                    "https://sso.bjtu.edu.cn/sso/login", bad
                )

    async def test_sso_login_happy_path(self):
        session = QueueSession(
            [
                FakeResponse(
                    "https://mis.bjtu.edu.cn/home/",
                    status_code=302,
                    headers={"Location": "/auth/nsso/?next=/home/"},
                ),
                FakeResponse(
                    "https://mis.bjtu.edu.cn/auth/nsso/?next=/home/",
                    status_code=302,
                    headers={"Location": SSO_AUTHORIZE_FIXTURE_URL},
                ),
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse(
                    "https://sso.bjtu.edu.cn/sso/login",
                    status_code=302,
                    headers={
                        "Location": "https://mis.bjtu.edu.cn/auth/ncallback/?redirect_to=/home/&state=1&code=CODE-x"
                    },
                ),
                FakeResponse(
                    "https://mis.bjtu.edu.cn/auth/ncallback/?redirect_to=/home/&state=1&code=CODE-x",
                    status_code=302,
                    headers={"Location": "https://mis.bjtu.edu.cn/home/"},
                ),
                FakeResponse(
                    "https://mis.bjtu.edu.cn/home/",
                    text='<section class="name_right"><h3><a>测试同学，欢迎</a></h3></section>',
                ),
                FakeResponse(
                    "https://mis.bjtu.edu.cn/module/module/10/",
                    text='<form id="redirect" action="https://aa.bjtu.edu.cn/sso"></form>',
                ),
                FakeResponse("https://aa.bjtu.edu.cn/notice/item/", text="<html>aa</html>"),
            ]
        )
        grabber = make_grabber(session)
        messages = []

        async def send(msg):
            messages.append(msg)

        ok = await grabber.login(send)
        self.assertTrue(ok)
        self.assertEqual(grabber.username, "测试同学")

        post_method, post_url, post_kwargs = session.requests[3]
        self.assertEqual(post_method, "POST")
        self.assertEqual(post_url, "https://sso.bjtu.edu.cn/sso/login")
        self.assertFalse(post_kwargs["allow_redirects"])
        self.assertEqual(post_kwargs["headers"]["Origin"], "https://sso.bjtu.edu.cn")
        self.assertEqual(post_kwargs["headers"]["Referer"], SSO_AUTHORIZE_FIXTURE_URL)
        self.assertEqual(post_kwargs["data"]["flowId"], "flow-fixture")
        self.assertEqual(post_kwargs["data"]["username"], "student")
        self.assertEqual(post_kwargs["data"]["loginType"], "username_password")
        self.assertEqual(post_kwargs["data"]["captcha"], "")
        self.assertNotEqual(post_kwargs["data"]["password"], "secret")
        self.assertEqual(decrypt_sm2_fixture(post_kwargs["data"]["password"]), "secret")

        # 无 query 的 form#redirect action 会补上 "?"（与 KMP 保持一致）
        self.assertEqual(session.requests[7][1], "https://aa.bjtu.edu.cn/sso?")

    async def test_active_mis_session_skips_sso_post_and_accepts_direct_aa(self):
        session = QueueSession(
            [
                FakeResponse("https://mis.bjtu.edu.cn/home/", text="<html>home</html>"),
                FakeResponse("https://aa.bjtu.edu.cn/home/index/", text="<html>aa</html>"),
                FakeResponse(
                    "https://aa.bjtu.edu.cn/schoolcensus/schoolcensus/stucensuscard/",
                    text="<small>欢迎您，</small>李四\n",
                ),
            ]
        )
        grabber = make_grabber(session)
        messages = []

        async def send(msg):
            messages.append(msg)

        ok = await grabber.login(send)
        self.assertTrue(ok)
        self.assertEqual(grabber.username, "李四")
        self.assertEqual([r[0] for r in session.requests], ["GET", "GET", "GET"])

    async def test_wrong_password_fails_immediately_without_retry(self):
        session = QueueSession(
            [
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse(
                    "https://sso.bjtu.edu.cn/sso/login",
                    text=sso_login_page_fixture(
                        '{"code":40400,"msg":"账号或密码错误","data":null,"success":false}'
                    ),
                ),
            ]
        )
        grabber = make_grabber(session, password="wrong")
        messages = []

        async def send(msg):
            messages.append(msg)

        ok = await grabber.login(send)
        self.assertFalse(ok)
        self.assertEqual(messages[-1]["command"], "error")
        self.assertIn("账号或密码错误", messages[-1]["error"])
        self.assertEqual(sum(1 for r in session.requests if r[0] == "POST"), 1)

    async def test_captcha_challenge_switches_mode_and_submits_json(self):
        img_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\ncaptcha").decode("ascii")
        session = QueueSession(
            [
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse(
                    "https://sso.bjtu.edu.cn/sso/login",
                    text=sso_login_page_fixture(
                        '{"code":41100,"msg":"need captcha","data":{"captchaType":"penggle.image"}}'
                    ),
                ),
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse(
                    "https://sso.bjtu.edu.cn/api/captcha/getCaptcha",
                    text=json.dumps(
                        {
                            "code": 20000,
                            "data": {
                                "captchaId": "captcha.code.fixture",
                                "captchaImg": img_b64,
                            },
                        }
                    ),
                ),
                FakeResponse("https://mis.bjtu.edu.cn/home/", text="<html>home</html>"),
                FakeResponse(
                    "https://mis.bjtu.edu.cn/module/module/10/",
                    text='<form id="redirect" action="https://aa.bjtu.edu.cn/sso?ticket=abc"></form>',
                ),
                FakeResponse("https://aa.bjtu.edu.cn/home/", text="<html>aa</html>"),
                FakeResponse(
                    "https://aa.bjtu.edu.cn/schoolcensus/schoolcensus/stucensuscard/",
                    text="<small>欢迎您，</small>王五\n",
                ),
            ]
        )
        grabber = make_grabber(session)
        messages = []

        async def send(msg):
            messages.append(msg)
            if msg.get("command") == "captcha-image" and msg.get("mode") == "sso":
                self.assertEqual(grabber.captcha_mode, "sso")
                grabber.manual_captcha_queue.put_nowait("AB12C")

        ok = await grabber.login(send)
        self.assertTrue(ok)
        self.assertEqual(grabber.captcha_mode, "course")
        self.assertEqual(grabber.username, "王五")

        captcha_post = session.requests[4]
        self.assertEqual(captcha_post[0], "POST")
        self.assertEqual(captcha_post[1], "https://sso.bjtu.edu.cn/sso/login")
        self.assertEqual(
            captcha_post[2]["data"]["captcha"],
            '{"captchaId":"captcha.code.fixture","captchaValue":"AB12C"}',
        )
        # 已有 ?ticket=abc 的跳转地址不能被追加第二个 "?"
        self.assertEqual(
            session.requests[6][1], "https://aa.bjtu.edu.cn/sso?ticket=abc"
        )

    async def test_redirect_outside_sso_and_mis_is_rejected(self):
        session = QueueSession(
            [
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse(
                    "https://sso.bjtu.edu.cn/sso/login",
                    status_code=302,
                    headers={"Location": "http://evil.example/steal"},
                ),
            ]
        )
        grabber = make_grabber(session)
        messages = []

        async def send(msg):
            messages.append(msg)

        ok = await grabber.login(send)
        self.assertFalse(ok)
        self.assertEqual(messages[-1]["command"], "error")
        self.assertEqual(len(session.requests), 2)

    async def test_sso_server_error_is_not_retried(self):
        session = QueueSession(
            [
                FakeResponse(SSO_AUTHORIZE_FIXTURE_URL, text=sso_login_page_fixture()),
                FakeResponse("https://sso.bjtu.edu.cn/sso/login", status_code=502),
            ]
        )
        grabber = make_grabber(session)
        messages = []

        async def send(msg):
            messages.append(msg)

        ok = await grabber.login(send)
        self.assertFalse(ok)
        self.assertIn("502", messages[-1]["error"])
        self.assertEqual(sum(1 for r in session.requests if r[0] == "POST"), 1)

    def test_course_config_allows_missing_model_path(self):
        cfg = login_module.CourseConfig.from_dict(
            {
                "qwenApiKey": "k",
                "courseList": "网球 07, 高数",
                "seniorCheck": False,
                "monitorOnly": True,
                "username": "u",
                "password": "p",
                "courseType": "required",
            }
        )
        self.assertEqual(cfg.model_path, "")
        self.assertEqual(cfg.course_list, ["网球 07", "高数"])

    def test_cross_courses_parse_and_redirect_handling(self):
        cross_html = """
        <table>
          <tr><th>选择</th><th>原定学期</th><th>课程</th><th>余量</th><th>学分</th><th>属性/类型</th><th>上课教师</th><th>时间地点</th><th>限选说明</th></tr>
          <tr><td><input type="checkbox" name="checkboxs" value="169848"></td><td>2027-2028-2</td><td>M302008B:计算机网络原理 02 计算机学院</td><td>28</td><td>4.0</td><td>必修/考试</td><td>陆杨</td><td>周五</td><td>说明</td></tr>
          <tr><td>已选</td><td>2027-2028-2</td><td>M202012B:工程经济与项目管理 02 计算机学院</td><td>0</td><td>1.0</td><td>必修/考查</td><td>张骏温</td><td>周一</td><td>说明</td></tr>
          <tr><td><input type="checkbox" disabled value="169999"></td><td>2027-2028-2</td><td>M302008B:计算机网络原理 03 计算机学院</td><td>0</td><td>4.0</td><td>必修/考试</td><td>刘强</td><td>周三</td><td>说明</td></tr>
        </table>
        """

        class CrossSession:
            def get(self, url, **kwargs):
                self.url = url
                self.kwargs = kwargs
                return FakeResponse(url, text=cross_html)

        grabber = make_grabber(CrossSession())
        grabber.config.course_type = "cross"
        grabber.config.course_list = ["计算机网络原理", "工程经济与项目管理"]
        courses = grabber.get_available_courses()
        self.assertFalse(grabber.session.kwargs["allow_redirects"])
        self.assertIn("iframe=cross", grabber.session.url)
        self.assertEqual(len(courses), 3)
        self.assertEqual(courses[0]["id"], "169848")
        self.assertEqual(courses[0]["number"], "28")
        self.assertEqual(courses[0]["teacher"], "陆杨")
        self.assertEqual(courses[1]["id"], "已选")
        self.assertEqual(courses[2]["id"], "不可选")

        redirect_session = QueueSession(
            [
                FakeResponse(
                    "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=load&iframe=cross&page=1&perpage=1000",
                    status_code=302,
                    headers={"Location": "/course_selection/courseselecttask/selects/"},
                )
            ]
        )
        grabber2 = make_grabber(redirect_session)
        grabber2.config.course_type = "cross"
        grabber2.config.course_list = ["计算机网络原理"]
        with self.assertRaisesRegex(Exception, "当前阶段未开放跨年级选课"):
            grabber2.get_available_courses()

    def test_restudy_skips_empty_placeholder_and_parses_tab(self):
        empty_html = """
        <table><tr><td>已选</td></tr></table>
        <table><tr><td>必修</td></tr></table>
        <div id="restudy"><table>
          <tr><th>选择</th><th>课程</th><th>课余量</th><th>学分</th><th>属性</th><th>类型</th><th>教师</th><th>时间</th><th>说明</th></tr>
          <tr><td colspan="9">暂无课程!</td></tr>
        </table></div>
        """
        grabber = make_grabber(QueueSession([FakeResponse("https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/", text=empty_html)]))
        grabber.config.course_type = "restudy"
        grabber.config.course_list = ["高数"]
        self.assertEqual(grabber.get_available_courses(), [])

        non_empty_html = empty_html.replace(
            '<tr><td colspan="9">暂无课程!</td></tr>',
            '<tr><td><input type="checkbox" value="200001"></td><td>A100001B:高数 01</td><td>3</td><td>4.0</td><td>重修</td><td>考试</td><td>赵老师</td><td>周一</td><td></td></tr>',
        )
        grabber2 = make_grabber(QueueSession([FakeResponse("https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/", text=non_empty_html)]))
        grabber2.config.course_type = "restudy"
        grabber2.config.course_list = ["高数"]
        courses = grabber2.get_available_courses()
        self.assertEqual(len(courses), 1)
        self.assertEqual(courses[0]["id"], "200001")
        self.assertEqual(courses[0]["number"], "3")
        self.assertEqual(courses[0]["teacher"], "赵老师")

    async def test_submit_course_includes_is_cross_flag(self):
        class RefreshResp:
            status_code = 200
            content = b'{"key":"k1"}'

            def json(self):
                return {"key": "k1"}

        class ImgResp:
            status_code = 200
            headers = {"Content-Type": "image/png"}
            content = b"\x89PNG\r\n\x1a\n123"

        session = QueueSession(
            [
                RefreshResp(),
                ImgResp(),
                FakeResponse(
                    "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=submit",
                    status_code=200,
                ),
                FakeResponse(
                    "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/",
                    text='message += "选课成功！<br/>";',
                ),
            ]
        )
        grabber = make_grabber(session)
        grabber.config.course_type = "cross"
        original_ocr = login_module.qwen_ocr
        login_module.qwen_ocr = lambda *_args, **_kwargs: {
            "success": True,
            "result": "安全",
        }
        try:
            events = [ev async for ev in grabber.submit_course("169848", "计算机网络原理 02")]
        finally:
            login_module.qwen_ocr = original_ocr

        post_method, post_url, post_kwargs = session.requests[2]
        self.assertEqual(post_method, "POST")
        self.assertIn("action=submit", post_url)
        self.assertIn("is_cross=true", post_kwargs["data"])
        self.assertIn("checkboxs=169848", post_kwargs["data"])
        self.assertTrue(any(e.get("command") == "grab-success" for e in events))

    async def test_auto_mode_merges_tabs_dedupes_and_submits_per_course_source(self):
        selects_html = """
        <table><tr><td>已选</td></tr></table>
        <table>
          <tr><th>选择</th><th>课程</th><th>课余量</th><th>学分</th><th>属性</th><th>类型</th><th>教师</th><th>时间</th><th>说明</th></tr>
          <tr><td><input type="checkbox" value="168059"></td><td>C312018B:口译 03</td><td>4</td><td>2.0</td><td>限选</td><td>考试</td><td>李婉玉</td><td>周一</td><td></td></tr>
        </table>
        <div id="restudy"><table>
          <tr><th>选择</th><th>课程</th><th>课余量</th><th>学分</th><th>属性</th><th>类型</th><th>教师</th><th>时间</th><th>说明</th></tr>
          <tr><td><input type="checkbox" value="200001"></td><td>A100001B:高数 01</td><td>2</td><td>4.0</td><td>重修</td><td>考试</td><td>赵老师</td><td>周二</td><td></td></tr>
        </table></div>
        """
        cross_html = """
        <table>
          <tr><th>选择</th><th>原定学期</th><th>课程</th><th>余量</th><th>学分</th><th>属性/类型</th><th>上课教师</th><th>时间地点</th><th>限选说明</th></tr>
          <tr><td><input type="checkbox" value="169855"></td><td>2027-2028-2</td><td>M302009B:数据库系统原理 02</td><td>22</td><td>4.0</td><td>必修/考试</td><td>林友芳</td><td>周五</td><td></td></tr>
          <tr><td><input type="checkbox" value="168059"></td><td>2026-2027-2</td><td>C312018B:口译 03</td><td>4</td><td>2.0</td><td>限选/考试</td><td>李婉玉</td><td>周一</td><td></td></tr>
        </table>
        """

        class AutoSession:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                if "iframe=cross" in url:
                    return FakeResponse(url, text=cross_html)
                return FakeResponse(url, text=selects_html)

        grabber = make_grabber(AutoSession())
        grabber.config.course_type = "auto"
        grabber.config.course_list = ["口译 03", "高数 01", "数据库系统原理 02"]
        courses = grabber.get_available_courses()
        by_id = {c["id"]: c for c in courses}
        self.assertEqual(len(courses), 3)
        self.assertEqual(by_id["168059"]["source"], "required")
        self.assertEqual(by_id["200001"]["source"], "restudy")
        self.assertEqual(by_id["169855"]["source"], "cross")

        # 确认 auto 模式下 submit_course 按 course_source 决定是否带 is_cross=true
        class RefreshResp:
            status_code = 200
            content = b'{"key":"k1"}'

            def json(self):
                return {"key": "k1"}

        class ImgResp:
            status_code = 200
            headers = {"Content-Type": "image/png"}
            content = b"\x89PNG\r\n\x1a\n123"

        original_ocr = login_module.qwen_ocr
        login_module.qwen_ocr = lambda *_args, **_kwargs: {
            "success": True,
            "result": "安全",
        }
        try:
            for cid, source, expect_cross in (
                ("168059", "required", False),
                ("169855", "cross", True),
            ):
                sess = QueueSession(
                    [
                        RefreshResp(),
                        ImgResp(),
                        FakeResponse(
                            "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=submit"
                        ),
                        FakeResponse(
                            "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/",
                            text='message += "选课成功！<br/>";',
                        ),
                    ]
                )
                g = make_grabber(sess)
                g.config.course_type = "auto"
                _ = [ev async for ev in g.submit_course(cid, "test", course_source=source)]
                post_data = sess.requests[2][2]["data"]
                self.assertEqual("is_cross=true" in post_data, expect_cross)
        finally:
            login_module.qwen_ocr = original_ocr

    def test_auto_mode_skips_closed_cross_tab(self):
        selects_html = """
        <table><tr><td>已选</td></tr></table>
        <table>
          <tr><th>选择</th><th>课程</th><th>课余量</th><th>学分</th><th>属性</th><th>类型</th><th>教师</th><th>时间</th><th>说明</th></tr>
          <tr><td><input type="checkbox" value="168059"></td><td>C312018B:口译 03</td><td>4</td><td>2.0</td><td>限选</td><td>考试</td><td>李婉玉</td><td>周一</td><td></td></tr>
        </table>
        """

        class ClosedCrossSession:
            def __init__(self):
                self.cross_calls = 0

            def get(self, url, **kwargs):
                if "iframe=cross" in url:
                    self.cross_calls += 1
                    return FakeResponse(
                        url,
                        status_code=302,
                        headers={"Location": "/course_selection/courseselecttask/selects/"},
                    )
                return FakeResponse(url, text=selects_html)

        sess = ClosedCrossSession()
        grabber = make_grabber(sess)
        grabber.config.course_type = "auto"
        grabber.config.course_list = ["口译 03"]
        courses1 = grabber.get_available_courses()
        courses2 = grabber.get_available_courses()
        self.assertEqual(len(courses1), 1)
        self.assertEqual(len(courses2), 1)
        self.assertEqual(sess.cross_calls, 1)

    def test_system_ssl_context_includes_geotrust_intermediate(self):
        pem = login_module._GEOTRUST_G2_TLS_CN_2022_CA1_PEM
        der = ssl.PEM_cert_to_DER_cert(pem)
        self.assertEqual(
            hashlib.sha256(der).hexdigest().upper(),
            "05DC9EDC0FDDFA975A1432EF806EC780078B5362AD45AF76DB15C907630DB25D",
        )
        ctx = login_module._build_system_ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreater(ctx.cert_store_stats()["x509_ca"], 1)

        empty_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        empty_ctx.load_verify_locations(cadata=pem)
        self.assertEqual(empty_ctx.cert_store_stats()["x509_ca"], 1)


if __name__ == "__main__":
    unittest.main()
