#!__PYTHON__
import importlib
import json
import os
import sys
import time
import traceback
import urllib.error
import urllib.request

# Lambda's import precedence: function code, layers, then the runtime-provided SDK.
PYTHON_DIR = "python{}.{}".format(*sys.version_info[:2])
sys.path[:0] = [
    os.environ.get("LAMBDA_TASK_ROOT", "/var/task"),
    "/opt/python/lib/{}/site-packages".format(PYTHON_DIR),
    "/opt/python",
    "/var/lang/lib/{}/site-packages".format(PYTHON_DIR),
]
API = "http://{}/2018-06-01/runtime".format(os.environ["AWS_LAMBDA_RUNTIME_API"])
invocation_logs = None
log_bytes = 0
dropped_log_bytes = 0
LOG_LIMIT = 128 * 1024

class InvocationTee:
    """A persistent stdout/stderr that also records output of the active invocation.

    Handler modules (and logging handlers they configure) may keep a reference to the stream
    they saw at import time, so the stream object itself must never be swapped.
    """

    def __init__(self, stream):
        self._stream = stream

    @property
    def encoding(self):
        return self._stream.encoding

    def write(self, data):
        global log_bytes, dropped_log_bytes
        written = self._stream.write(data)
        # Read the global once: another thread may end the invocation concurrently.
        logs = invocation_logs
        if logs is not None:
            # Concurrent writers can overshoot the limit; a negative slice would keep text.
            remaining = max(0, LOG_LIMIT - log_bytes)
            # Bound the encoding allocation too, even for one very large write.
            retained = data[:remaining].encode("utf-8")[:remaining].decode("utf-8", errors="ignore") if len(logs) < 4096 else ""
            size = len(retained.encode("utf-8"))
            if retained:
                logs.append(retained)
            log_bytes += size
            dropped_log_bytes += len(data) - len(retained)
        return written

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def flush(self):
        self._stream.flush()

    def isatty(self):
        return self._stream.isatty()

    def fileno(self):
        return self._stream.fileno()

    def __getattr__(self, name):
        return getattr(self._stream, name)

sys.stdout = InvocationTee(sys.stdout)
sys.stderr = InvocationTee(sys.stderr)

class CognitoIdentity:
    def __init__(self):
        self.cognito_identity_id = None
        self.cognito_identity_pool_id = None

class LambdaContext:
    def __init__(self, request_id, invoked_function_arn, deadline_ms):
        self.aws_request_id = request_id
        self.invoked_function_arn = invoked_function_arn
        self.function_name = os.environ.get("AWS_LAMBDA_FUNCTION_NAME")
        self.function_version = os.environ.get("AWS_LAMBDA_FUNCTION_VERSION")
        self.memory_limit_in_mb = os.environ.get("AWS_LAMBDA_FUNCTION_MEMORY_SIZE")
        self.log_group_name = os.environ.get("AWS_LAMBDA_LOG_GROUP_NAME")
        self.log_stream_name = os.environ.get("AWS_LAMBDA_LOG_STREAM_NAME")
        self.identity = CognitoIdentity()
        self.client_context = None
        self._deadline_ms = deadline_ms

    def get_remaining_time_in_millis(self):
        return max(0, self._deadline_ms - int(time.time() * 1000))

class FaultException(Exception):
    """A runtime fault reported with a Lambda error type instead of a Python class name."""

    def __init__(self, error_type, message):
        super().__init__(message)
        self.error_type = error_type

def load_handler(handler_name):
    try:
        module_name, function_name = handler_name.rsplit(".", 1)
    except ValueError as error:
        raise FaultException("Runtime.MalformedHandlerName", "Bad handler '{}': {}".format(handler_name, error)) from None
    segments = module_name.split("/")
    if module_name.startswith("/") or "\\" in module_name or "\0" in module_name or any(segment in ("", ".", "..") for segment in segments):
        raise FaultException("Runtime.MalformedHandlerName", "Bad handler '{}'".format(handler_name))
    try:
        module = importlib.import_module(module_name.replace("/", "."))
    except ImportError as error:
        raise FaultException("Runtime.ImportModuleError", "Unable to import module '{}': {}".format(module_name, error)) from None
    except SyntaxError as error:
        raise FaultException("Runtime.UserCodeSyntaxError", "Syntax error in module '{}': {}".format(module_name, error)) from None
    try:
        return getattr(module, function_name)
    except AttributeError:
        # The Lambda Python runtime completes Init and fails each invocation instead.
        message = "Handler '{}' missing on module '{}'".format(function_name, module_name)

        def missing_handler(event, context):
            raise FaultException("Runtime.HandlerNotFound", message)

        return missing_handler

def error_payload(error):
    if isinstance(error, FaultException):
        return {"errorType": error.error_type, "errorMessage": str(error), "stackTrace": []}
    return {
        "errorType": type(error).__name__,
        "errorMessage": str(error),
        "stackTrace": traceback.format_exception(error),
    }

def log_error(payload, error):
    frames = [] if isinstance(error, FaultException) else traceback.format_tb(error.__traceback__)
    lines = ["[ERROR] {}: {}".format(payload["errorType"], payload["errorMessage"]), "Traceback (most recent call last):"]
    lines.extend(frame.rstrip("\n") for frame in frames)
    sys.stdout.write("\n".join(lines) + "\n")

def start_capture():
    global invocation_logs, log_bytes, dropped_log_bytes
    invocation_logs = []
    log_bytes = 0
    dropped_log_bytes = 0

def end_capture():
    global invocation_logs
    logs = invocation_logs
    if dropped_log_bytes:
        logs.append("\n[locallycloud: {} log characters dropped because the capture limit was exceeded]\n".format(dropped_log_bytes))
    captured = "".join(logs)
    invocation_logs = None
    sys.stdout.flush()
    sys.stderr.flush()
    return captured

def post(path, payload, error_type=None, runtime_fault=False):
    headers = {"content-type": "application/json"}
    if error_type:
        error_type = "".join(c for c in error_type if c.isascii() and (c.isalnum() or c == "."))
        headers["lambda-runtime-function-error-type"] = error_type or "Runtime.Unknown"
    if runtime_fault:
        # Private header: the runtime itself failed, so the environment is reset.
        headers["locallycloud-runtime-fault"] = "1"
    request = urllib.request.Request(
        API + path,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(request):
        pass

# Init: import the handler before the first `next`; on failure report `/init/error` and exit.
start_capture()
handler = None
init_error = None
try:
    handler = load_handler(os.environ.get("_HANDLER", ""))
except Exception as error:
    init_error = error_payload(error)
    log_error(init_error, error)
init_output = end_capture()
try:
    post("/init/logs", [init_output])
except Exception:
    pass
if init_error is not None:
    post("/init/error", init_error, init_error["errorType"])
    sys.exit(1)

while True:
    with urllib.request.urlopen(API + "/invocation/next") as response:
        if response.status == 204:
            break
        request_id = response.headers["lambda-runtime-aws-request-id"]
        invoked_function_arn = response.headers["lambda-runtime-invoked-function-arn"]
        deadline_ms = int(response.headers["lambda-runtime-deadline-ms"])
        trace_id = response.headers.get("lambda-runtime-trace-id")
        body = response.read()

    if trace_id:
        os.environ["_X_AMZN_TRACE_ID"] = trace_id
    else:
        os.environ.pop("_X_AMZN_TRACE_ID", None)
    start_capture()
    runtime_fault = False
    try:
        event = json.loads(body)
        context = LambdaContext(request_id, invoked_function_arn, deadline_ms)
        outcome_path = "/invocation/{}/response".format(request_id)
        outcome_payload = handler(event, context)
        json.dumps(outcome_payload)
    except Exception as error:
        outcome_path = "/invocation/{}/error".format(request_id)
        # As the AWS client: no error-type header; Lambda reports it `Unhandled` and keeps
        # the environment.
        outcome_payload = error_payload(error)
        log_error(outcome_payload, error)
    finally:
        captured = end_capture()

    try:
        post(
            "/invocation/{}/logs".format(request_id),
            [captured],
        )
    except Exception as error:
        outcome_path = "/invocation/{}/error".format(request_id)
        outcome_payload = {
            "errorType": "RuntimeLogDeliveryError",
            "errorMessage": "Runtime log delivery failed: {}".format(error),
            "stackTrace": traceback.format_exception(error),
        }
        runtime_fault = True
    post(outcome_path, outcome_payload, runtime_fault=runtime_fault)
