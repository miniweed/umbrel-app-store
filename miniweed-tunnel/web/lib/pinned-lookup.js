'use strict';

/**
 * Builds a `lookup` function for http(s).request that always answers with an
 * address that was already resolved and validated (anti DNS-rebinding).
 *
 * Node >= 20 enables `autoSelectFamily` (Happy Eyeballs) by default, and then
 * net.connect calls `lookup` with `{ all: true }` and expects an array of
 * `{ address, family }`. Answering with the (address, family) form in that
 * case makes the connection fail with "Invalid IP address: undefined", so both
 * forms must be supported.
 *
 * @param {string} address
 * @param {number} family
 */
function pinnedLookup(address, family) {
  return function lookup(_hostname, options, callback) {
    if (typeof options === 'function') {
      callback = options;
      options = {};
    }
    if (options && options.all) return callback(null, [{ address, family }]);
    return callback(null, address, family);
  };
}

module.exports = { pinnedLookup };
