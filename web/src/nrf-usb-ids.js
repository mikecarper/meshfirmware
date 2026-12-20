// Exact manufacturer/factory nRF52 bootloader USB identities. These identify
// serial-DFU mode only: shared IDs never establish the physical board or grant
// permission to write. Keep the UI and payload-safety checks on one inventory.
// Nano G2 Ultra and Muzi Base retain the factory descriptors reviewed in
// OTAFIX src/boards/{nano_g2_ultra,muzi_base}/board.h (2026-10-30).
export const nrfDfuUsbIds=Object.freeze([
  '2886:0044','2886:0045','2886:0057','2886:0064','2886:0065','2886:1667',
  '239a:0029','239a:002a','239a:0071','239a:0081','239a:00b3','239a:00da',
  '4251:8695',
]);

// Native Arduino app CDC descriptors, including the T-Echo's NRF52 DK port.
// These are mode hints only. The matching DFU descriptors are listed above.
// Meshtastic Muzi Base declares 239a:cafe in boards/muzi-base.json.
export const nrfApplicationUsbIds=Object.freeze(['239a:8029','239a:802a','239a:cafe','2886:8044','2886:8045','2886:8064','2886:8065']);

// MeshCore variants using boards/rak4631.json all embed this USB product,
// even when getManufacturerName() and the EndF target identify another board.
export const rakUsbProduct='WisCore RAK4631 Board';
export const rakUsbTargets=[
  // Application model, EndF family, catalog hardware
  ['RAK 4631','RAK4631','RAK WisBlock / WisMesh (RAK 4631)'],
  ['RAK WisMesh Tag','RAK_WisMesh_Tag','RAK WisMesh Tag'],
  ['muzi works R1 Neo','R1Neo','Muzi Works R1 Neo'],
  ['GAT562 30S Mesh Kit','GAT562_30S_Mesh_Kit','GAT-IoT GAT562 30s'],
  ['GAT562 EVB Pro','GAT562_Mesh_EVB_Pro','GAT-IoT GAT562 EVB Pro'],
  ['GAT562 Mesh Tracker Pro','GAT562_Mesh_Tracker_Pro','GAT-IoT GAT562 Tracker'],
  ['GAT562 Mesh Watch 13','GAT562_Mesh_Watch13','GAT-IoT GAT562 Mesh Watch13'],
];
