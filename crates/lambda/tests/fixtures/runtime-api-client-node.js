#!/usr/bin/node
'use strict';
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const util = require('node:util');

const api = `http://${process.env.AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime`;
// Captured before user code loads: tracers (aws-xray-sdk `captureHTTPsGlobal`, Powertools
// Tracer) replace the `http.request` property and instrument `fetch`, so Runtime API calls
// through the saved reference never appear in, or attach to, user traces.
const runtimeRequest = http.request;
const runtimeAgent = new http.Agent({ keepAlive: true });
const taskRoot = path.resolve(process.env.LAMBDA_TASK_ROOT || '/var/task');
const handlerName = process.env._HANDLER ?? '';
let invocationLogs = null;
let logBytes = 0;
let droppedLogBytes = 0;
const logLimit = 128 * 1024;

function captureWrites(stream) {
  const write = stream.write.bind(stream);
  stream.write = (chunk, encoding, callback) => {
    if (invocationLogs !== null) {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), typeof encoding === 'string' ? encoding : 'utf8');
      const size = invocationLogs.length < 4096 ? Math.min(data.length, logLimit - logBytes) : 0;
      if (size > 0) invocationLogs.push(data.subarray(0, size).toString('utf8'));
      logBytes += size;
      droppedLogBytes += data.length - size;
    }
    return write(chunk, encoding, callback);
  };
}

captureWrites(process.stdout);
captureWrites(process.stderr);

// The AWS client's text log format (LogPatch): the global console methods write
// `<ISO time>\t<request id>\t<LEVEL>\t<message>` to stdout, `console.log` as INFO; the request
// id is `undefined` until the first invocation and then the latest one. Loggers with their own
// `Console` on `process.stdout` (Powertools) bypass the patch and stay raw.
let currentRequestId;
for (const [method, level] of Object.entries({
  trace: 'TRACE', debug: 'DEBUG', info: 'INFO', warn: 'WARN', error: 'ERROR', fatal: 'FATAL',
})) {
  console[method] = (message, ...params) => {
    process.stdout.write(`${new Date().toISOString()}\t${currentRequestId}\t${level}\t${util.format(message, ...params)}\n`);
  };
}
console.log = console.info;

function startCapture() {
  invocationLogs = [];
  logBytes = 0;
  droppedLogBytes = 0;
}

function endCapture() {
  const logs = invocationLogs ?? [];
  if (droppedLogBytes > 0) logs.push(`\n[locallycloud: ${droppedLogBytes} log bytes dropped because the capture limit was exceeded]\n`);
  invocationLogs = null;
  return logs;
}

class RuntimeError extends Error {
  constructor(name, message) {
    super(message);
    Object.defineProperty(this, 'name', { value: name });
    Error.captureStackTrace(this, RuntimeError);
  }
}

// `.js` is ESM when the nearest package.json has `"type": "module"`; the lookup stops at a
// `node_modules` directory, as in the AWS client.
function folderHasTypeModule(folder) {
  if (folder.endsWith('/node_modules')) return false;
  const manifest = path.join(folder, 'package.json');
  if (fs.existsSync(manifest)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (pkg) return pkg.type === 'module';
    } catch {
      return false;
    }
  }
  if (folder === path.dirname(folder)) return false;
  return folderHasTypeModule(path.dirname(folder));
}

function tryRequire(file) {
  return fs.existsSync(file) ? require(file) : undefined;
}

async function tryImport(file) {
  return fs.existsSync(file) ? await import(pathToFileURL(file).href) : undefined;
}

// The AWS client's lookup (`UserFunction.js`): the extensionless path (a file or a directory
// index), `.js` per package.json `type`, `.mjs`, `.cjs`, then Node resolution from the task
// root and module root (`node_modules` packages).
async function loadModule(moduleRoot, moduleName) {
  const lambdaStylePath = path.resolve(taskRoot, moduleRoot, moduleName);
  const extensionless = tryRequire(lambdaStylePath);
  if (extensionless) return extensionless;
  const jsPath = `${lambdaStylePath}.js`;
  const typeModule = fs.existsSync(jsPath) && folderHasTypeModule(path.dirname(jsPath));
  if (!typeModule) {
    const loaded = tryRequire(jsPath);
    if (loaded) return loaded;
  }
  const loaded = (typeModule && (await tryImport(jsPath)))
    || (await tryImport(`${lambdaStylePath}.mjs`))
    || tryRequire(`${lambdaStylePath}.cjs`);
  if (loaded) return loaded;
  return require(require.resolve(moduleName, { paths: [taskRoot, path.resolve(taskRoot, moduleRoot)] }));
}

async function loadHandler() {
  // As the AWS client: only `..` is rejected, so absolute (`/opt/...`) and `./` module roots
  // work. The basename splits on its first '.' into the module name and a dotted property
  // path (`src/app.handlers.main` -> module root `src/`, module `app`, `handlers.main`).
  if (handlerName.includes('..') || handlerName.includes('\0')) {
    throw new RuntimeError('Runtime.MalformedHandlerName', `'${handlerName}' is not a valid handler name. Use absolute paths when specifying root directories in handler names.`);
  }
  const moduleAndHandler = path.basename(handlerName);
  const moduleRoot = handlerName.substring(0, handlerName.indexOf(moduleAndHandler));
  const match = moduleAndHandler.match(/^([^.]*)\.(.*)$/);
  if (!match) {
    throw new RuntimeError('Runtime.MalformedHandlerName', 'Bad handler');
  }
  const [, moduleName, handlerPath] = match;
  let loaded;
  try {
    loaded = await loadModule(moduleRoot, moduleName);
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new RuntimeError('Runtime.UserCodeSyntaxError', `${error.name}: ${error.message}`);
    }
    if (error?.code === 'MODULE_NOT_FOUND' || error?.code === 'ERR_MODULE_NOT_FOUND') {
      throw new RuntimeError('Runtime.ImportModuleError', `Error: ${error.message}`);
    }
    throw error;
  }
  const handler = handlerPath.split('.').reduce((value, key) => value?.[key], loaded);
  if (!handler) {
    throw new RuntimeError('Runtime.HandlerNotFound', `${handlerName} is undefined or not exported`);
  }
  if (typeof handler !== 'function') {
    throw new RuntimeError('Runtime.HandlerNotFound', `${handlerName} is not a function`);
  }
  return handler;
}

function errorPayload(error) {
  return JSON.stringify({
    errorType: error?.name ?? 'Error',
    errorMessage: error?.message ?? String(error),
    stackTrace: String(error?.stack ?? '').split('\n').slice(1),
  });
}

function logError(requestId, label, error) {
  const record = JSON.stringify({
    errorType: error?.name ?? 'Error',
    errorMessage: error?.message ?? String(error),
    stack: String(error?.stack ?? '').split('\n'),
  });
  process.stderr.write(`${new Date().toISOString()}\t${requestId}\tERROR\t${label} \t${record}\n`);
}

function runtimeCall(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = runtimeRequest(`${api}${path}`, { method, headers, agent: runtimeAgent }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => resolve({
        status: response.statusCode,
        ok: response.statusCode >= 200 && response.statusCode < 300,
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    request.on('error', reject);
    request.end(body);
  });
}

async function post(path, body, headers = {}) {
  const response = await runtimeCall('POST', path, body, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    ...headers,
  });
  if (!response.ok) throw new Error(`Runtime API ${path} failed with ${response.status}`);
}

// Init: load the handler before the first `next`; on failure report `/init/error` and exit.
async function initialize() {
  startCapture();
  let handler;
  let initFailed = false;
  let initError;
  try {
    handler = await loadHandler();
  } catch (error) {
    initFailed = true;
    initError = error;
    logError('undefined', 'Uncaught Exception', error);
  }
  try {
    await post('/init/logs', JSON.stringify(endCapture()));
  } catch {
    // Init output is best effort; the runtime still reports its Init outcome.
  }
  if (initFailed) {
    const errorType = String(initError?.name ?? '').replace(/[^A-Za-z0-9.]/g, '') || 'Runtime.Unknown';
    await post('/init/error', errorPayload(initError), { 'lambda-runtime-function-error-type': errorType });
    process.exit(1);
  }
  return handler;
}

async function invoke(handler, next) {
  const requestId = next.headers['lambda-runtime-aws-request-id'];
  const invokedFunctionArn = next.headers['lambda-runtime-invoked-function-arn'];
  const deadlineMs = Number(next.headers['lambda-runtime-deadline-ms']);
  const traceId = next.headers['lambda-runtime-trace-id'];
  currentRequestId = requestId;
  if (traceId) {
    process.env._X_AMZN_TRACE_ID = traceId;
  } else {
    delete process.env._X_AMZN_TRACE_ID;
  }
  startCapture();
  let outcomePath;
  let outcomeBody;
  let outcomeHeaders = {};
  try {
    const event = JSON.parse(next.body);
    const context = {
      callbackWaitsForEmptyEventLoop: true,
      functionName: process.env.AWS_LAMBDA_FUNCTION_NAME,
      functionVersion: process.env.AWS_LAMBDA_FUNCTION_VERSION,
      memoryLimitInMB: process.env.AWS_LAMBDA_FUNCTION_MEMORY_SIZE,
      logGroupName: process.env.AWS_LAMBDA_LOG_GROUP_NAME,
      logStreamName: process.env.AWS_LAMBDA_LOG_STREAM_NAME,
      awsRequestId: requestId,
      invokedFunctionArn,
      getRemainingTimeInMillis: () => Math.max(0, deadlineMs - Date.now()),
    };
    outcomePath = `/invocation/${requestId}/response`;
    outcomeBody = JSON.stringify((await handler(event, context)) ?? null);
  } catch (error) {
    // As the AWS client: no error-type header; Lambda reports it `Unhandled` and keeps the
    // environment.
    outcomePath = `/invocation/${requestId}/error`;
    outcomeBody = errorPayload(error);
    logError(requestId, 'Invoke Error', error);
  }

  const logs = endCapture();
  try {
    await post(`/invocation/${requestId}/logs`, JSON.stringify(logs));
  } catch (error) {
    // A runtime fault: the private header resets the environment.
    outcomePath = `/invocation/${requestId}/error`;
    outcomeBody = errorPayload(new Error(`Runtime log delivery failed: ${error.message}`));
    outcomeHeaders = { 'locallycloud-runtime-fault': '1' };
  }
  await post(outcomePath, outcomeBody, outcomeHeaders);
}

async function main() {
  const handler = await initialize();
  while (true) {
    const next = await runtimeCall('GET', '/invocation/next');
    if (next.status === 204) break;
    if (!next.ok) throw new Error(`Runtime API next failed with ${next.status}`);
    await invoke(handler, next);
  }
}

main().catch((error) => {
  process.stderr.write(`${String(error?.stack ?? error)}\n`);
  process.exit(1);
});
