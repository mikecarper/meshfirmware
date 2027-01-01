// Padded application SHA-256 (independent of the filename and UF2 headers).
// Solo puts either its main filesystem or ExtraFS at 0xD4000..0xECFFF.
// This overlaps the paired settings backup. Use these only for single-app
// installation. Review each new release's layout before adding any entries.
// https://github.com/MarekZegare4/MeshCore-Solo/releases
export const soloStorageConflicts = new Set([
  'b3fb76fb8cc72501c98d6084a334047e9e93d66b013120ebc2a2254a042e48c0', // v2.5.2 GAT562-30S-Mesh-Kit
  '5fbdfed1edc6d573846c9e52db7749bf156154d340ee4f535a52b82f1a5a75a5', // v2.5.2 GAT562-Mesh-Tracker-Pro
  '22139449bcbb602405f8ca36bca4e804c87039645ede9ee4e2540efc826afef1', // v2.5.2 GAT562-Mesh-Watch13
  'e2e749b6bc202a38f17fdb9fae6dd90397084eca8cef797ef6df29bee5faccc3', // v2.5.2 Heltec-t1
  '70b10d8eddfa2a1ad8e8cae2e14dab2c07cc0056a73c5659f8677e6e4d08d670', // v2.5.2 LilyGo-T-Echo-Lite-keyshield
  'fb74d8c75187248ccf5a157ebbe9ae70f711945f9b1beccc3576c204b8f3af80', // v2.5.2 LilyGo-T-Echo
  'ab7c1044c83e6787031158fc26c2ff91a198fdcbae78251194657671ce8f9014', // v2.5.2 Muzi-Base-Duo-superIO
  '5133dc07a14650981c35a7a00f37d95cfc6f7c7811e6a47edb8d5df769b8c7b5', // v2.5.2 Muzi-Base-Uno-superIO
  '413a9df066a9200d5339888be76d00d21137e2b547152f0cb30ac3425bad768e', // v2.5.2 ProMicro
  '65467c5e411efb3e2bd202dca85734bce15812aa46deaeb395d3f0b6e5f29d88', // v2.5.2 Simpson
  '9e54c99d306124f923dcfb23fb57f58604c35d6224dd1a2c381389e8a895c4af', // v2.5.2 WioTrackerL1
  '21fefc482cd1cffb226cf5d449af9cd8650af6b0041fb627b8918b1ed101b865', // v2.5.2 WioTrackerL1Eink-landscape
  'f47a560a2ae71dfc620904f9b220a4f4f13bfb1bf02ded4263823934151278bb', // v2.5.2 WioTrackerL1Eink-portrait
  '63e5214127363f971d69e8d0434cae08e8593cfc08f98eb564a1da2d5c41b5a7', // v2.5.2 WioTrackerL1Eink213c
  '2d3091db9edfac539bd59dbe75d988b1fa6274aa3807ed8e967983285ce66583', // v2.5.2 WioTrackerL1Eink42
  'f791d62d56840358def71acbcd7b1d3a3c23d5b06bfdb87c790638218d01c951', // v2.5.2 WioTrackerL1Eink426
  '13928d6e5225d92b90cdf6ae8acb8f472e77cc88707028471f435a904993458e', // v2.6.0-rc1 GAT562-30S-Mesh-Kit
  '548364cb9763579dd0bf04daf582262e00eb87c715430b17fec0a2619a15fb49', // v2.6.0-rc1 GAT562-Mesh-Tracker-Pro
  '2f378fe22e549b0715d85d2bdfe373ba5e8db49eab5c3b3a654282336960b31a', // v2.6.0-rc1 GAT562-Mesh-Watch13
  '99315046acd9f40afba730d2ed164ae4b9bcebbc94a252e5ddadbc5be3b7ac4e', // v2.6.0-rc1 Heltec-t1
  '9309d73512be192238dffcad56267e8fb21db9ebf725521f05e63923afca1ef5', // v2.6.0-rc1 LilyGo-T-Echo-Lite-keyshield
  '27e1280094d5ee5a3600c82034cac98f3456823fbe0b4f3d00760eefe8ce0859', // v2.6.0-rc1 LilyGo-T-Echo
  'dd0f642e30761ec1dcc160d9cb1b842d98802302a56136646af47ca06019271d', // v2.6.0-rc1 Muzi-Base-Duo-superIO
  '90d4480fb10a7fcc3194623e8571301294fcd81a9fcabf0167cd0e64d6ee0e87', // v2.6.0-rc1 Muzi-Base-Uno-superIO
  '70aac42443ec59614dfaf63203bfd45630f236b2ce4b848f5cc22308a441a870', // v2.6.0-rc1 ProMicro
  '22d27772a2fc8754ce8642f21b3f0381c2934f935dc6a6a7faf63c661c10ed63', // v2.6.0-rc1 Simpson
  '7c99fe460f37cc55395f5aaa1ecbec93383a635a2a75c0c06cfd8443499ebe98', // v2.6.0-rc1 WioTrackerL1-1W
  'c2bf8912b49d3ac40a1e438b29dee6c56fa9d53f3ad6857887cf47980d4b577a', // v2.6.0-rc1 WioTrackerL1
  'c29cc84c1e97a7591bb174e9242b370cbd752fbb277fdfcdd61d12dd9d94cd8e', // v2.6.0-rc1 WioTrackerL1Eink-landscape
  '475e83cba7d992e133231feb89ed4a57e8caa9ec01113a69d20f93a784fdad5c', // v2.6.0-rc1 WioTrackerL1Eink-portrait
  '313772230cb2de6cb624130b24ca5f40f47d602d2c3abea29dac30dd90e3341a', // v2.6.0-rc1 WioTrackerL1Eink213c
  'aa3433a8f9ef5022b195f98cd41a17e37accd4b927adc8267b183ff253a42e11', // v2.6.0-rc1 WioTrackerL1Eink42
  'f84c535af45c1f0eeb8472ffdb1a4d9dac5e820fcfd1e00785f78523a41c211c', // v2.6.0-rc1 WioTrackerL1Eink426
]);
