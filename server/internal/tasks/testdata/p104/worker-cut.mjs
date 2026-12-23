import { advance, workerTransport } from "../../../../../cli/packages/cli/dist/persistent-worker.js";

const [origin, root, id, mode, json] = process.argv.slice(2);
const io = workerTransport(origin, root, id);
const lease = JSON.parse(json);
try {
  const result = await advance(async (route, body) => {
    if (mode === "ack-drop" && route === "readback") process.kill(process.pid,"SIGKILL");
    return io.call(route,body);
  }, lease, async () => {
    if (mode === "checkpoint-cut") process.kill(process.pid,"SIGKILL");
  });
  console.log(JSON.stringify(result));
} finally {
  io.close();
}
