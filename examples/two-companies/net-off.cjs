// Loaded before the verifier by run.mjs: any try to reach the network throws. It is a lock on this one process, not
// on the machine; to see it for yourself, pull the cable and run the same command.
const net = require("node:net");
const refuse = () => { throw new Error("NET-OFF: this process tried to use the network"); };
net.Socket.prototype.connect = refuse;
require("node:dns").lookup = refuse;
globalThis.fetch = refuse;
