'use strict';

/**
 * Vanish Mode sweeper.
 *
 * Every SWEEP_INTERVAL_MS (10 s):
 *   1. calls sweep_vanish_sessions() as service_role (transitions stale active -> ending,
 *      due ending -> ended + DB purge, returns queued storage objects)
 *   2. deletes those objects through the Supabase Storage API (bucket-relative paths)
 *   3. confirms only successfully deleted paths with complete_vanish_cleanup()
 *
 * Runs port-free; safe to instantiate in tests with dependency injection.
 */

const rules = require('./vanishRules');

function defaultStorageDeleter({ supabaseApi, fetchImpl }) {
  async function deleteBucketObjects(bucket, paths) {
    if (!rules.STORAGE_BUCKETS.has(bucket)) {
      return { ok: false, status: 0, error: 'invalid_bucket', deleted: [] };
    }
    const clean = (paths || []).filter((p) => rules.isSafeObjectPath(p));
    if (!clean.length) return { ok: true, status: 200, deleted: [] };
    const token = typeof supabaseApi.serviceToken === 'function' ? supabaseApi.serviceToken() : null;
    if (!token) return { ok: false, status: 0, error: 'no_service_token', deleted: [] };
    let res;
    try {
      res = await fetchImpl(`${supabaseApi.SUPABASE_URL}/storage/v1/object/${encodeURIComponent(bucket)}`, {
        method: 'DELETE',
        headers: {
          apikey: supabaseApi.SUPABASE_KEY,
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ prefixes: clean }),
      });
    } catch (err) {
      return { ok: false, status: 0, error: (err && err.message) || 'network_error', deleted: [] };
    }
    // 404 means the object is already gone (deleted elsewhere / never uploaded): treat as success.
    if (res.ok || res.status === 404) {
      return { ok: true, status: res.status, deleted: clean };
    }
    return { ok: false, status: res.status, error: `storage_${res.status}`, deleted: [] };
  }
  return { deleteBucketObjects };
}

function createVanishSweeper(deps = {}) {
  const supabaseApi = deps.supabaseApi || require('./supabase');
  const fetchImpl = deps.fetchImpl || fetch;
  const logger = typeof deps.logger === 'function' ? deps.logger : () => {};
  const intervalMs = Number.isFinite(deps.intervalMs) ? deps.intervalMs : rules.SWEEP_INTERVAL_MS;
  const batchSize = Number.isFinite(deps.batchSize) ? deps.batchSize : rules.MAX_STORAGE_BATCH;
  const deleter = deps.deleter || defaultStorageDeleter({ supabaseApi, fetchImpl });

  let timer = null;
  let inFlight = false;

  async function sweepOnce() {
    if (inFlight) return { ok: false, skipped: 'in_flight' };
    inFlight = true;
    try {
      const sweep = await supabaseApi.rpcAsService('sweep_vanish_sessions', {});
      if (!sweep.ok) {
        return { ok: false, skipped: 'rpc_failed', status: sweep.status || 0 };
      }
      const data = sweep.data && typeof sweep.data === 'object' ? sweep.data : {};
      const grouped = rules.groupStorageObjects(data.storage_objects);
      let deleted = 0;
      let queued = 0;
      let failed = 0;
      let completed = 0;

      for (const [sessionId, byBucket] of grouped.entries()) {
        let sessionComplete = false;
        for (const [bucket, paths] of byBucket.entries()) {
          for (const batch of rules.chunk(paths, batchSize)) {
            queued += batch.length;
            let result;
            try {
              result = await deleter.deleteBucketObjects(bucket, batch);
            } catch (err) {
              result = { ok: false, error: (err && err.message) || 'delete_error' };
            }
            if (!result || !result.ok) {
              failed += batch.length;
              logger('vanish storage delete failed', sessionId.slice(0, 8), bucket, result && result.error);
              continue;
            }
            const confirmed = Array.isArray(result.deleted) ? result.deleted : batch;
            deleted += confirmed.length;
            const done = await supabaseApi.rpcAsService('complete_vanish_cleanup', {
              p_session: sessionId,
              p_bucket_id: bucket,
              p_paths: confirmed,
            });
            if (done.ok && done.data && done.data.remaining === 0) sessionComplete = true;
          }
        }
        if (sessionComplete) completed += 1;
      }

      return {
        ok: true,
        ended: Number(data.ended_sessions) || 0,
        pruned: Number(data.pruned_sessions) || 0,
        queued,
        deleted,
        failed,
        completed,
      };
    } catch (err) {
      return { ok: false, error: (err && err.message) || 'sweep_error' };
    } finally {
      inFlight = false;
    }
  }

  function start() {
    if (timer) return;
    timer = setInterval(() => {
      sweepOnce()
        .then((result) => {
          if (result && result.ok && (result.deleted > 0 || result.failed > 0 || result.ended > 0)) {
            logger('vanish sweep', 'ended', result.ended, 'deleted', result.deleted, 'failed', result.failed);
          }
        })
        .catch((err) => logger('vanish sweep error', (err && err.message) || String(err)));
    }, intervalMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  function stop() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  return { sweepOnce, start, stop };
}

module.exports = {
  createVanishSweeper,
  defaultStorageDeleter,
};
