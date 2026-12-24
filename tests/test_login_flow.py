import asyncio
import importlib.util
import json
import pathlib
import sys
import types
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_login_module():
    """Load login.py without requiring the bundled OCR runtime in CI."""
    fake_onnxruntime = types.ModuleType("onnxruntime")
    fake_onnxruntime.set_default_logger_severity = lambda _level: None
    fake_onnxruntime.InferenceSession = object

    fake_websockets = types.ModuleType("websockets")

    class FakeBeautifulSoup:
        def __init__(self, *_args, **_kwargs):
            pass

    fake_bs4 = types.ModuleType("bs4")
    fake_bs4.BeautifulSoup = FakeBeautifulSoup

    fake_image = types.SimpleNamespace(
        LANCZOS=1,
        open=lambda *_args, **_kwargs: None,
    )
    fake_pil = types.ModuleType("PIL")
    fake_pil.Image = fake_image

    replacements = {
        "onnxruntime": fake_onnxruntime,
        "websockets": fake_websockets,
        "bs4": fake_bs4,
        "PIL": fake_pil,
    }
    previous = {name: sys.modules.get(name) for name in replacements}
    sys.modules.update(replacements)
    try:
        module_name = "login_under_test"
        spec = importlib.util.spec_from_file_location(
            module_name, ROOT / "src" / "login.py"
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for name, previous_module in previous.items():
            if previous_module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous_module


login_module = load_login_module()


class FakeWebSocket:
    closed = False

    def __init__(self):
        self.messages = []

    async def send(self, message):
        self.messages.append(json.loads(message))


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
        class FakeResponse:
            status_code = 302
            url = "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/"
            text = ""
            headers = {
                "Location": "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/"
            }
            is_redirect = True

        class FakeSession:
            def get(self, _url, **kwargs):
                self.kwargs = kwargs
                return FakeResponse()

        grabber = object.__new__(login_module.CourseGrabber)
        grabber.config = types.SimpleNamespace(
            course_type="elective",
            course_list=["跨文化交际英语 14"],
            senior_check=False,
        )
        grabber.session = FakeSession()

        with self.assertRaisesRegex(Exception, "当前阶段未开放任选课"):
            grabber.get_available_courses()

        self.assertFalse(grabber.session.kwargs["allow_redirects"])


if __name__ == "__main__":
    unittest.main()
