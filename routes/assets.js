import { readTarget } from '../lib/scope_gate.js';
import { readAssetFields } from '../lib/request_fields.js';

export function registerAssetRoutes(app, ctx) {
  const {
    appendAudit,
    assets,
    commitWorkspaceChanges,
    findAsset,
    getVisibleAssets,
    getVisibleRecord,
    nowEpoch,
    paginate,
    requireAuth,
    sha256Hex,
  } = ctx;

  app.get('/api/assets', requireAuth, (req, res) => {
    const type = String(req.query.asset_type || '').toLowerCase();
    const criticality = String(req.query.criticality || '').toLowerCase();
    const q = String(req.query.q || '').toLowerCase();
    let list = getVisibleAssets(req).map(({ findings: _details, ...asset }) => asset);
    if (type && type !== 'all') list = list.filter((a) => a.asset_type === type);
    if (criticality && criticality !== 'all') list = list.filter((a) => (a.criticality || '').toLowerCase() === criticality);
    if (q) list = list.filter((a) => `${a.asset} ${a.owner || ''}`.toLowerCase().includes(q));
    res.json(paginate(list, req.query.page, req.query.page_size || 100));
  });

  app.post('/api/assets', requireAuth, async (req, res) => {
    const target = readTarget(req.body?.asset || req.body?.url);
    const existing = findAsset(req.tenant.tenant_id, target);
    const { type, owner, criticality, tags } = readAssetFields(req.body);
    const rec = {
      asset_key: sha256Hex(`${req.tenant.tenant_id}:${target.toLowerCase()}`).slice(0, 16),
      tenant_id: req.tenant.tenant_id,
      asset: target,
      asset_type: 'web',
      owner: 'unassigned',
      criticality: 'medium',
      tags: [],
      first_seen: nowEpoch(),
      last_seen: nowEpoch(),
      ...existing,
      ...(type && { asset_type: type }),
      ...(owner && { owner }),
      ...(criticality && { criticality }),
      ...(tags && { tags }),
    };
    assets.set(rec.asset_key, rec);
    await appendAudit({ event: existing ? 'asset_metadata_updated' : 'asset_registered', target, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(existing ? 200 : 201).json(getVisibleAssets(req).find((a) => a.asset_key === rec.asset_key));
  });

  app.get('/api/assets/:assetKey', requireAuth, (req, res) => {
    const asset = getVisibleAssets(req).find((a) => a.asset_key === req.params.assetKey);
    if (!asset) return res.status(404).json({ detail: 'Unknown asset' });
    res.json(asset);
  });

  app.patch('/api/assets/:assetKey', requireAuth, async (req, res) => {
    const asset = getVisibleRecord(assets, req, req.params.assetKey);
    if (!asset) return res.status(404).json({ detail: 'Unknown asset' });
    const { owner, criticality } = readAssetFields({ owner: req.body?.owner, criticality: req.body?.criticality });
    if (owner !== undefined) asset.owner = owner;
    if (criticality !== undefined) asset.criticality = criticality;
    assets.set(asset.asset_key, asset);
    await appendAudit({ event: 'asset_metadata_updated', target: req.params.assetKey, tenant_id: asset.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(getVisibleAssets(req).find((a) => a.asset_key === asset.asset_key));
  });
}
