'use strict';

// A TLSSocket wrapped around an already-connected TCP socket (the HTTP CONNECT
// tunnel pattern) has connecting === false while the ServerHello, or a TLS 1.3
// NewSessionTicket sent as its own record, is still on the underlying fd.
// hasPendingRead() peeks that fd. The pending-read guard must not treat those
// bytes as unread HTTP on a fresh socket. A reused keep-alive TLS socket with
// unread ciphertext must still be discarded.
//
// See: https://github.com/nodejs/node/issues/68144

const common = require('../common');
if (!common.hasCrypto)
  common.skip('missing crypto');

const assert = require('assert');
const { fork } = require('child_process');
const http = require('http');
const http2 = require('http2');
const https = require('https');
const net = require('net');
const tls = require('tls');
const fixtures = require('../common/fixtures');

const keyPath = fixtures.path('keys', 'agent1-key.pem');
const certPath = fixtures.path('keys', 'agent1-cert.pem');

if (process.argv[2] === 'server') {
  const fs = require('fs');
  const key = fs.readFileSync(process.argv[3]);
  const cert = fs.readFileSync(process.argv[4]);
  let raw = null;

  const server = tls.createServer({
    key,
    cert,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
  }, (socket) => {
    socket.on('error', () => {});
    let buffered = '';
    socket.on('data', (chunk) => {
      buffered += chunk.toString('latin1');
      while (buffered.includes('\r\n\r\n')) {
        const end = buffered.indexOf('\r\n\r\n') + 4;
        buffered = buffered.slice(end);
        socket.write(
          'HTTP/1.1 200 OK\r\n' +
          'Content-Length: 2\r\n' +
          'Connection: keep-alive\r\n' +
          '\r\n' +
          'ok',
        );
      }
    });
  });
  server.on('secureConnection', (socket) => {
    raw = socket._parent;
    raw.on('error', () => {});
  });
  server.on('tlsClientError', () => {});

  const h2 = http2.createSecureServer({ key, cert }, (req, res) => {
    res.end('ok');
  });
  h2.on('error', () => {});

  process.on('message', common.mustCall((message) => {
    if (message === 'inject') {
      assert.ok(raw && !raw.destroyed);
      // An unread TLS record on the raw fd. TLS 1.3 hides the inner content
      // type, so a peek cannot tell this from a NewSessionTicket.
      raw.write(Buffer.from([
        0x17, 0x03, 0x03, 0x00, 0x05,
        0x01, 0x02, 0x03, 0x04, 0x05,
      ]));
    }
  }));

  // Parent death must not leave this process listening.
  process.on('disconnect', () => process.exit(0));

  let ready = 0;
  function listening() {
    if (++ready === 2) {
      process.send({
        event: 'listening',
        port: server.address().port,
        h2port: h2.address().port,
      });
    }
  }
  server.listen(0, '127.0.0.1', listening);
  h2.listen(0, '127.0.0.1', listening);
  return;
}

function busy(ms) {
  const until = Date.now() + ms;
  while (Date.now() < until);
}

function busyWaitPending(handle, what) {
  const deadline = Date.now() + common.platformTimeout(2000);
  while (!handle.hasPendingRead()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`);
  }
}

function tlsOptions(socket) {
  return {
    socket,
    servername: 'agent1',
    rejectUnauthorized: false,
  };
}

function connectTunnel(port, callback) {
  const raw = net.connect(port, '127.0.0.1', common.mustCall(() => {
    const socket = tls.connect(tlsOptions(raw));
    raw.on('error', () => {});
    socket.on('error', () => {});
    // Block this thread so the other process can put the whole ServerHello
    // flight in the kernel buffer before initRead or onSocketNT runs.
    busy(common.platformTimeout(50));
    assert.strictEqual(raw._handle.hasPendingRead(), true);
    assert.strictEqual(socket.connecting, false);
    callback(socket);
  }));
  raw.on('error', () => {});
}

function requestOverSocket(port, options, callback) {
  const req = http.request({
    host: '127.0.0.1',
    port,
    ...options,
  }, common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (chunk) => { body += chunk; });
    res.on('end', common.mustCall(() => {
      assert.strictEqual(body, 'ok');
      assert.strictEqual(req.reusedSocket, false);
      callback();
    }));
  }));
  req.on('error', common.mustNotCall());
  req.end();
  return req;
}

function testFreshAgent(port, callback) {
  const agent = new http.Agent();
  agent.createConnection = common.mustCall((options, cb) => {
    connectTunnel(port, common.mustCall((socket) => {
      assert.strictEqual(socket._handle.hasPendingRead(), true);
      cb(null, socket);
    }));
  });
  requestOverSocket(port, { agent }, () => {
    agent.destroy();
    callback();
  });
}

function testCreateConnection(port, callback) {
  const req = http.request({
    host: '127.0.0.1',
    port,
    createConnection: common.mustCall((options, cb) => {
      connectTunnel(port, common.mustCall((socket) => {
        assert.strictEqual(socket._handle.hasPendingRead(), true);
        cb(null, socket);
      }));
    }),
  }, common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    res.resume();
    res.on('end', common.mustCall(() => {
      assert.strictEqual(req.reusedSocket, false);
      req.socket.destroy();
      callback();
    }));
  }));
  req.on('error', common.mustNotCall());
  req.end();
}

function testHandedSocket(port, callback) {
  connectTunnel(port, common.mustCall((socket) => {
    // http.request with no agent, handed an already-connected socket.
    const req = http.request({
      host: '127.0.0.1',
      port,
      createConnection: common.mustCall(() => socket),
    }, common.mustCall((res) => {
      assert.strictEqual(res.statusCode, 200);
      res.resume();
      res.on('end', common.mustCall(() => {
        assert.strictEqual(req.reusedSocket, false);
        req.socket.destroy();
        callback();
      }));
    }));
    req.on('error', common.mustNotCall());
    req.end();
  }));
}

function stopParentRead(raw) {
  // TLSWrap reads the parent fd itself. net.Socket#pause() does not call
  // readStop unless that socket owns the buffered read, so the ticket would
  // be consumed before onSocketNT and this case would not run. Stopping the
  // handle leaves the record in the kernel buffer, where hasPendingRead peeks.
  const handle = raw._handle;
  handle.reading = false;
  assert.strictEqual(handle.readStop(), 0);
}

function startParentRead(raw) {
  const handle = raw._handle;
  handle.reading = true;
  assert.strictEqual(handle.readStart(), 0);
}

function testSeparateTicket(port, callback) {
  const raw = net.connect(port, '127.0.0.1', common.mustCall(() => {
    const socket = tls.connect(tlsOptions(raw));
    raw.on('error', () => {});
    socket.on('error', () => {});
    let sessions = 0;
    socket.on('session', () => { sessions++; });
    socket.once('secureConnect', common.mustCall(() => {
      // OpenSSL sends NewSessionTicket only after the client Finished, so it
      // is not pending at secureConnect. Stop reads, then wait for that record.
      assert.strictEqual(socket.connecting, false);
      assert.strictEqual(socket.secureConnecting, false);
      assert.strictEqual(raw._handle.hasPendingRead(), false);
      stopParentRead(raw);
      const deadline = Date.now() + common.platformTimeout(2000);
      function waitPending() {
        if (raw._handle.hasPendingRead()) {
          assert.strictEqual(sessions, 0);
          const agent = new http.Agent();
          agent.createConnection = common.mustCall((options, cb) => {
            assert.strictEqual(raw._handle.hasPendingRead(), true);
            cb(null, socket);
            // onSocketNT is queued for next tick, before the poll that reads.
            startParentRead(raw);
          });
          requestOverSocket(port, { agent }, common.mustCall(() => {
            assert.ok(sessions > 0);
            agent.destroy();
            callback();
          }));
          return;
        }
        assert.ok(Date.now() < deadline, 'timed out waiting for ticket');
        setImmediate(waitPending);
      }
      waitPending();
    }));
  }));
  raw.on('error', () => {});
}

function httpsOptions(port, agent) {
  return {
    host: '127.0.0.1',
    port,
    servername: 'agent1',
    rejectUnauthorized: false,
    agent,
  };
}

function testReusedCiphertext(port, callback) {
  const agent = new https.Agent({ keepAlive: true });
  const options = httpsOptions(port, agent);
  const first = https.get(options, common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    res.resume();
    res.on('end', common.mustCall(() => {
      process.nextTick(common.mustCall(() => {
        const buckets = Object.values(agent.freeSockets);
        assert.strictEqual(buckets.length, 1);
        const free = buckets[0][0];
        child.send('inject');
        busyWaitPending(free._handle, 'unread ciphertext');
        assert.strictEqual(free.destroyed, false);

        const second = https.get(options, common.mustCall((res2) => {
          let body = '';
          res2.setEncoding('utf8');
          res2.on('data', (chunk) => { body += chunk; });
          res2.on('end', common.mustCall(() => {
            assert.strictEqual(res2.statusCode, 200);
            assert.strictEqual(body, 'ok');
            assert.strictEqual(free.destroyed, true);
            assert.strictEqual(second.reusedSocket, false);
            agent.destroy();
            callback();
          }));
        }));
        second.on('error', common.mustNotCall());
      }));
    }));
  }));
  first.on('error', common.mustNotCall());
}

function testGlobalAgent(port, callback) {
  const req = https.get(httpsOptions(port, https.globalAgent), common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(req.reusedSocket, false);
    res.resume();
    res.on('end', common.mustCall(() => {
      https.globalAgent.destroy();
      callback();
    }));
  }));
  req.on('error', common.mustNotCall());
}

function testHttp2(h2port, callback) {
  const raw = net.connect(h2port, '127.0.0.1', common.mustCall(() => {
    const socket = tls.connect({
      ...tlsOptions(raw),
      ALPNProtocols: ['h2'],
    });
    raw.on('error', () => {});
    socket.on('error', () => {});
    busy(common.platformTimeout(50));
    assert.strictEqual(raw._handle.hasPendingRead(), true);
    assert.strictEqual(socket.connecting, false);
    const session = http2.connect(`https://127.0.0.1:${h2port}`, {
      createConnection: common.mustCall(() => socket),
      rejectUnauthorized: false,
    });
    const req = session.request({ ':path': '/' });
    req.on('response', common.mustCall((headers) => {
      assert.strictEqual(headers[':status'], 200);
    }));
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', common.mustCall(() => {
      assert.strictEqual(body, 'ok');
      session.close();
      session.once('close', () => {
        if (!raw.destroyed)
          raw.destroy();
        callback();
      });
    }));
    req.on('error', common.mustNotCall());
    req.end();
    session.on('error', common.mustNotCall());
  }));
  raw.on('error', () => {});
}

const child = fork(__filename, ['server', keyPath, certPath], {
  stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
});
let finished = false;
child.on('error', (err) => {
  assert.fail(err);
});
child.on('exit', (code, signal) => {
  if (!finished)
    assert.fail(`server exited early: ${code} ${signal}`);
});
process.on('exit', () => {
  if (!finished)
    child.kill();
});

const failTimer = setTimeout(() => {
  assert.fail('timed out');
}, common.platformTimeout(5000));

child.once('message', common.mustCall((message) => {
  assert.strictEqual(message.event, 'listening');
  testFreshAgent(message.port, common.mustCall(() => {
    testCreateConnection(message.port, common.mustCall(() => {
      testHandedSocket(message.port, common.mustCall(() => {
        testSeparateTicket(message.port, common.mustCall(() => {
          testReusedCiphertext(message.port, common.mustCall(() => {
            testGlobalAgent(message.port, common.mustCall(() => {
              testHttp2(message.h2port, common.mustCall(() => {
                finished = true;
                clearTimeout(failTimer);
                child.kill();
              }));
            }));
          }));
        }));
      }));
    }));
  }));
}));
