const http = require('http');
const { pinnedLookup } = require('../lib/pinned-lookup');

// No module mocks here on purpose: this exercises Node's real net/http stack,
// where autoSelectFamily (default since Node 20) calls lookup with { all: true }.
describe('pinnedLookup', () => {
  let server;
  let port;

  beforeAll(done => {
    // keepAlive off so close() does not wait on idle sockets.
    server = http.createServer((req, res) => res.end('ok'));
    server.keepAliveTimeout = 1;
    server.listen(0, '127.0.0.1', () => {
      port = server.address().port;
      done();
    });
  });

  afterAll(done => { server.close(done); });

  function get(options) {
    return new Promise((resolve, reject) => {
      const r = http.request({ port, path: '/', method: 'GET', ...options }, res => {
        res.resume();
        resolve(res.statusCode);
      });
      r.on('error', reject);
      r.end();
    });
  }

  test('connects to a hostname target with autoSelectFamily on (Node default)', async () => {
    await expect(get({
      hostname: 'service.invalid',
      autoSelectFamily: true,
      lookup: pinnedLookup('127.0.0.1', 4)
    })).resolves.toBe(200);
  });

  test('connects to a hostname target with autoSelectFamily off', async () => {
    await expect(get({
      hostname: 'service.invalid',
      autoSelectFamily: false,
      lookup: pinnedLookup('127.0.0.1', 4)
    })).resolves.toBe(200);
  });

  test('answers both callback shapes', () => {
    const lookup = pinnedLookup('10.0.0.5', 4);
    lookup('x', { all: true }, (err, list) => expect(list).toEqual([{ address: '10.0.0.5', family: 4 }]));
    lookup('x', {}, (err, addr, fam) => expect([addr, fam]).toEqual(['10.0.0.5', 4]));
    lookup('x', (err, addr, fam) => expect([addr, fam]).toEqual(['10.0.0.5', 4]));
  });
});
