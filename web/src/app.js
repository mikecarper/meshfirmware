import './style.css';
import { sameDfuProfile, dfuProfileVersion } from './dfu-recovery.js';
import { readCurrentUf2 } from './current-uf2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { inspectFirmware, checkedZip, crc32, hash, fail, text, nrfSoftDeviceWarning } from './firmware.js';
import { SerialLink, flashNrf, touch1200, bootNrfApplication, readNrfBootCapabilities, readNrfDfuInfo, readUsbLoader, checkNrfApplicationCapacity, checkNrfApplicationTarget } from './serial.js';
import {generateDfuKey, deriveDfuKey, importDfuKey, savedDfuKey, saveDfuKey, publicKeyFingerprint} from './dfu-key.js';
import {personalizeBootloader, installationZip, signApplicationZip, recoveryMota} from './secure-bootloader.js';
import { petPanel } from './pet-panel.js';
import { readerPanel } from './reader-panel.js';
import { EspSession, validateEspWriteRecovery } from './esp.js';
import {espSlotChoices} from './esp-slots.js';
import { getCatalog, catalogProvider, catalogItemKey, httpsUrl, compareVersions, isPreviewVersion, latestStableFirmwareVersion } from './catalog.js';
import { MeshCore, backupCommonCli, verifyBackup, sealBackup, parseBackup, enterCompanionBinary, detectMeshCore, detectMeshCoreCompanion, backupSummary, cleanCliReply, companionBackupProof } from './meshcore.js';
import { chooseBluetoothRadio, RadioBluetoothLink } from './radio-bluetooth.js';
import { chooseSecureDfuDevice, chooseDfuModeDevice, requestDfuMode, readDfuRecovery, bootBluetoothApplication, uploadSecureDfu } from './secure-ble-dfu.js';
import { nordicApplicationZip, nordicReleaseZip, prepareCustomBootloader, prepareSecureBootloader, prepareUnsignedSecureDfu, secureBleTarget, resolveDfuProfile } from './secure-ble-package.js';
import { detectMeshtasticBluetooth } from './meshtastic.js';
import { chooseRippleUsbDevice, captureRippleUsb } from './ripple-usb.js';
import { ripplePayload, addRippleSdFiles, rippleSavedFilesZip, restoreRippleIdentity, wadameshIdentityImport } from './ripple-backup.js';
import { addWadameshFiles, wadameshFilesZip, wadameshSettingsImport } from './wadamesh-backup.js';
import { detectApplication } from './application-detection.js';
import { detectMeshtasticBoard } from './meshtastic-boards.js';
import { parseBootloaderInfo, detectBootloaderBoard } from './bootloader-info.js';
import { fileLoader, reportedLoader, selectLoader, supportsProfileQuery } from './bootloader-selection.js';
import { chooseBootloaderInfoFile } from './bootloader-info-file.js';
import { exportNativeBackup } from './backup-native.js';
import { backupCoverage } from './backup-coverage.js';
import { commonCliRestorePreview, restoreCommonCli, commonCliReplyState } from './common-cli.js';
import { quickSettingPlan, quickHotspotUrl, companionHotspotUrl } from './quick-settings.js';
import { WIFI_OTA_FLASHER_ORIGIN, WIFI_OTA_RADIO_ORIGIN, WIFI_OTA_PREPARE, wifiOtaIdentity, checkWifiOtaImage, sameWifiOtaIdentity, sendWifiOta } from './wifi-ota.js';
import { MERGED_COMPANION_MAC_COMMAND, mergedCompanionBackup, mergedCompanionMac, requireExpandedCompanionSlots, mergedCompanionBackupZip } from './merged-companion.js';
import { advertisedPoint, nodeSetupSteps, nodeSetupReadback, nodeSetupMatches, nodeSetupValue, saveCompanionLocation } from './node-setup.js';
import { getNetworkClock, checkRadioClock, syncRadioClock } from './radio-clock.js';
import { mountMeshCoreKeygen } from './meshcore-keygen-ui.js';
import { assessBoard, rakFamily, endfIdentity } from './board-safety.js';
import { assessFirmwareBoard } from './firmware-board.js';
import { BrowserPlanner } from './planner.js';
import { waitForMigration } from './migration.js';
import { recoveryPackage } from './bootloader-recovery.js';
import { detectBoard, detectRecoveryProfile, isSharedPagerModel } from './board-detection.js';
import { chooseFirmware, defaultFirmwareProvider, firmwareVersionWarning, matchesCatalogInstallMode, isRunningWadameshTak } from './automatic.js';
import { rememberPagerVariant, recallPagerVariant, forgetPagerVariant } from './remembered-pager.js';
import { chooseConnection, parseUsbMode, captureNrfDfuEvidence, nrfDfuEvidenceCurrent } from './connection-choice.js';
import { lookupUsbConnectionMap } from './usb-connection-map.js';
import usbConnectionMap from './data/usb-connection-map.json';
import { createNextStepScroller } from './next-step-scroll.js';
import { recoverEspRomAfterSignalError, serialControlSignalError, tryNativeUsbFallback, xiaoS3ManualBootAdvice } from './connection-fallback.js';
import { MigrationApproval } from './migration-approval.js';
import { assessBootloaderVersion } from './bootloader-version.js';
import { canReadBootSlots, readBootSlots, parseBootSlots, canChangeBootSlot, changeBootSlot, checkSlotStorage, completeBootSlotReply } from './dual-boot.js';
import { slotTrialImage, supportsBluetoothSlotTrial, sendBluetoothSlotTrial, trackerAlphaFile, pairedAppImage } from './bluetooth-slot-update.js';
import { fetchFirmwareBytes } from './downloads.js';
import { firmwareFilesLinks, firmwareReleaseUrl } from './firmware-links.js';
import { selectionLink } from './selection-link.js';
import {firmwareChoices,firmwareChoiceLabel,isRecommendedBuild,recommendedBuild} from './catalog-choices.js';
import { canonicalHardware } from './hardware-aliases.js';
import { nrfDfuUsbIds, nrfApplicationUsbIds } from './nrf-usb-ids.js';
import { nrfBoardCandidates } from './nrf-board-candidates.js';
import { espBoardCandidates } from './esp-board-candidates.js';
import { xiaoInstalledStatus, xiaoInfoProfile, xiaoBootloaderItem } from './xiao-bootloader.js';
import { postFlashBleAdvice } from './post-flash-advice.js';
import { createNrfActivationCheck, nrfApplicationVersion } from './nrf-activation.js';
import { inspectRadioDefaults, customizeRadioDefaults } from './radio-defaults.js';
import { displayFontInfo, loadBundledFont, makeDisplayFont, applyDisplayFont } from './display-font.js';
import { rasterizeFont, previewFont } from './font-raster.js';
import { resolveCustomFirmwareName } from './custom-firmware.js';
import {isWadamesh,wadameshDisplayAssessment,WADAMESH_STARTUP_NOTICE} from './wadamesh.js';
import {isWadameshProtocolProfile,isWadameshTakTouchProfile} from './wadamesh-profile.js';
import {prepareWadameshConfig,applyWadameshConfig} from './wadamesh-config.js';
import { createPostFlashSettingsPlan, applyPostFlashSettings } from './post-flash-settings.js';
import { createPostFlashCompanionRequest } from './post-flash-companion.js';
import { ipLocationPresetSuggestions, loadRadioPresets } from './radio-presets.js';
import { browserTimezonePresetSuggestions } from './timezone-presets.js';
import { requestIpLocation, subscribeIpLocation, whenVisible } from './ip-location.js';
import { readChannels, saveChannel, deleteChannel, hashtagChannel, readAutoAdd, saveAutoAdd } from './wadamesh-contacts-settings.js';
import { readManagedContacts, renameManagedContact, addManagedContact, removeManagedContact } from './managed-contacts.js';
import { clearPreparedWirelessUpdate, loadPreparedWirelessUpdate, savePreparedWirelessUpdate, sameWirelessTarget, warmWirelessUpdatePage } from './prepared-wireless-update.js';
import { prepareLocalBackupDownloads, requestLocalBackupDownload } from './local-backup-download.js';

const $ = id => document.getElementById(id);
// iPad Safari can identify itself as a Mac when it requests desktop sites.
const appleMobile = /iPhone|iPad|iPod/i.test(`${navigator.platform} ${navigator.userAgent}`)
  || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const androidMobile=/Android/i.test(navigator.userAgent);
const browserPlatform = navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '';
const usbDriverOs = appleMobile || /Android|CrOS/i.test(navigator.userAgent || '') ? ''
  : /\bWin/i.test(browserPlatform) ? 'windows'
  : /\bMac/i.test(browserPlatform) ? 'macos'
  : /\bLinux/i.test(browserPlatform) ? 'linux' : '';
let readerBooks, petTracking;
const chooserCancelled=Symbol('chooser-cancelled');
// A detected Meshtastic radio defaults to a fresh install. A later manual
// choice belongs to that radio; automatic defaults never authorize a write.
let installModeSource=null;
const state = { installMode:'update', port: null, pkg: null, esp: null, plan: null, generation: 0, busy: false, items: [], restore: null, directory: null, archive:null, archiveContext:null, automaticSha:null, automaticShaName:null, recoveryCatalog:null,loadedRecovery:null,planner:null, migration:null, downloaded:new Set(),item:null,device:null,manualSelections:{},detectedHardware:null,connection:null,boardDetected:false,recoveryManual:false,recoveryDetectionRequested:false,backupApproved:null,backup:null,recovery:null,espRecovery:null,verification:null,handoff:false };
// This write authorization is deliberately never saved in browser storage.
state.migrationApproval=null;state.approvalPort=null;state.approvalResetPort=null;state.approvalResumeRequested=null;
state.backupTextGeneration=0;
state.bluetooth=null;
state.wifiCompanionUpdate=null;
state.wifiCompanionExpansion=null;
state.wirelessDraft=null;
state.wirelessImage=null;
state.mergedPreserve=null;
state.mergedCompanionRestore=null;
state.skipBackupForOperation=false;
state.nextActionElement=null;state.nextDialogAction=null;state.finishedFirmware=null;
state.flashProgress=null;
state.flashResult=null;
state.knownApplicationPort=null;state.autoVerifyAttempt=null;state.autoVerificationRunning=false;
// This is backup intent only, never permission to reset, flash or substitute a
// USB-ID lookalike. It deliberately does not survive a page reload.
state.backupApplicationRequest=null;
// Resume preparation only, never a write, after this page's own nRF52 reset.
// Keep the exact image, install mode and pre-reset backup decision in memory.
state.nrfPrepareResume=null;
state.nrfDfuPortRequired=null;
// In-memory proof/confirmation applies only to one selected port, generation,
// and exact package. It never authorizes a firmware write or another reset.
state.nrfManualDfu=null;state.nrfDfuEvidence=null;state.nrfLastAttempt=null;
state.dfuBootProbe=null;
state.nrfReturn=null;
state.connectionTrial=null;
state.restorePreview=null;
state.restoreRetry=null;
state.importSelection=null;
state.rippleBackup=null;
state.wadameshBackup=null;
state.bootloaderInfo=null;state.nrfSoftDeviceInfo=null;state.applicationProbeFailed=false;
state.bootloaderCatalog=null;
state.loaderDetection=null;
state.catalogScope='';
state.transportModePort=null;
state.selectionLink=null;state.selectionCopyGeneration=0;state.selectionCopyPending=null;state.selectionCopyTimer=null;
state.applicationDetection=null;
state.radioReport=null;state.radioFailure=null;
// Display-only identity, bound to the exact port and freshly read application.
// A previously detected board must not label a newly selected DFU interface.
state.portLabelEvidence=null;
state.quickSettingsMessage=null;
// Original verified download + customization stay in this tab only. Never
// reuse a previous radio's defaults draft or treat a local hash as published.
state.radioDefaults=null;
state.postFlashSettingsApproval=null;state.postFlashSettingsResult=null;
state.wadameshConfigTarget=null;
state.nrfDfuHelpVisible=false;
state.wadameshManaged={target:null,channels:null,contacts:null,autoadd:null,hashtag:null};
state.radioPresets=null;
state.radioPresetsWarning=null;
state.radioPresetsSource=null;
let presetIpLocation = null;
const radioDefaultsFields=['radio-defaults-frequency','radio-defaults-bandwidth','radio-defaults-sf','radio-defaults-cr','radio-defaults-preamble','radio-defaults-power'];
const mediaMeshFields=['media-mesh-frequency','media-mesh-bandwidth','media-mesh-sf','media-mesh-cr','media-mesh-mode','media-mesh-preamble'];
const activeMediaMesh=preset=>['mediamesh','mediamesh-range','custom'].includes(preset);
function selectMediaMesh(presetId,crossId){$(crossId).value=activeMediaMesh($(presetId).value)?'off':'unchanged';}
function wadameshImageMetadata(pkg=state.pkg){
  if(isWadamesh(state.item)&&(!pkg||pkg===state.pkg))return state.item;
  // A renamed local BIN can still be identified by its complete validated
  // digest. Use catalog evidence, never a filename, for its TFT restriction.
  return pkg?.architecture==='esp32'?state.items.find(item=>isWadamesh(item)&&item.sha256===pkg.payloadHash)||null:null;
}
function wadameshSelected(){return !!wadameshImageMetadata()||isWadamesh($('provider').value);}
function radioSettingsAvailable(){const pkg=state.pkg;return !wadameshSelected()&&!!state.radioDefaults?.inspection&&!!pkg&&((pkg.architecture==='nrf52'&&pkg.kind==='application'&&!pkg.erase&&!pkg.destructive&&!/bootloader|^R_/i.test(pkg.name))||(pkg.architecture==='esp32'&&!pkg.expert));}
function radioDefaultsLocked(){return continuingDeviceFlow()||!!state.plan?.written||!!state.flashProgress||!!state.finishedFirmware;}
function assertRadioDefaultsReady(){if(state.radioDefaults?.dirty)fail('Apply the edited radio defaults before preparing or flashing.');}
function radioDefaultsSummary(){
  const draft=state.radioDefaults,s=draft?.appliedSettings;
  const embedded=draft?.provenance&&s?.enabled?`Custom factory radio defaults: ${s.frequencyHz/1e6} MHz / ${s.bandwidthHz/1000} kHz / SF${s.spreadingFactor} / CR4/${s.codingRate}; preamble ${s.preambleSymbols||'auto'}${s.txPowerDbm===null?'':`; TX ${s.txPowerDbm} dBm`}. Existing saved settings take precedence.`:'';
  return [embedded,draft?.postFlashPlan?`After startup verification, apply over USB: ${draft.postFlashPlan.summary}. These explicitly selected settings replace their saved values; all other settings are left unchanged.`:''].filter(Boolean).join(' ');
}
function postFlashSettingsStatus(){
  const result=state.postFlashSettingsResult;
  if(!result)return '';
  return result.complete?'Selected radio/MediaMesh settings applied and read back.':`Some selected radio/MediaMesh settings were not applied or verified: ${[...(result.result?.skipped||[]),...(result.result?.errors||[])].map(row=>typeof row==='string'?row:row.reason||row.message||row.setting||row.id||'unsupported setting').join('; ')||'check the operation log'}. No settings writes will be retried automatically.`;
}
async function applyQueuedRadioSettings(link,device,expected,port,generation,mc,automaticApproval=null){
  const ticket=state.postFlashSettingsApproval;
  if(!ticket||ticket.sha256!==expected.sha256||ticket.attempted)return;
  const isCurrent=()=>state.postFlashSettingsApproval===ticket&&state.verification===expected&&state.port===port&&state.generation===generation&&(!automaticApproval||state.migrationApproval===automaticApproval)&&/^[a-f0-9]{64}$/i.test(device.publicKey||'');
  if(!isCurrent())fail('Radio changed before applying the selected post-flash settings.');
  if(!expected.version){ticket.attempted=true;state.postFlashSettingsResult={sha256:expected.sha256,complete:false,result:{skipped:[{reason:'The target firmware version could not be established from validated image/release metadata. No post-flash settings were written.'}]}};log(postFlashSettingsStatus());return;}
  const request=mc?createPostFlashCompanionRequest(mc,device,{isCurrent}):async command=>{if(!isCurrent())fail('Radio changed before a settings command.');const reply=await link.command(command,1200);if(!isCurrent())fail('Radio changed while applying settings.');return reply;};
  // A failed/partially applied operation is never automatically replayed by a
  // verification retry. The final flash confirmation authorized this one run.
  ticket.attempted=true;
  notice('Firmware started. Applying the selected radio/MediaMesh settings over USB…');
  let result;
  try{result=await applyPostFlashSettings(ticket.plan,{request,isCurrent,log});}
  catch(error){if(isCurrent())state.postFlashSettingsResult={sha256:expected.sha256,complete:false,result:{errors:[{reason:error.message||String(error)}]}};throw error;}
  if(!isCurrent())fail('Radio changed before the settings result could be verified.');
  state.postFlashSettingsResult={sha256:expected.sha256,complete:result.complete===true,result};
  log(postFlashSettingsStatus());
  if($('flash-progress-dialog').open){$('flash-progress-advice').textContent=postFlashSettingsStatus();$('flash-progress-advice').hidden=false;}
}
function useFactoryDefaults(inspection){
  return inspection?.supported===true&&!(inspection.version===1&&$('radio-defaults-usb').checked);
}
function syncRadioDefaultsControls(){
  const draft=state.radioDefaults,locked=radioDefaultsLocked(),supported=radioSettingsAvailable(),editable=useFactoryDefaults(draft?.inspection);
  syncFontControls(draft,locked);
  $('radio-defaults').hidden=wadameshSelected();
  $('radio-defaults-load').disabled=state.busy||locked||(!state.pkg&&!$('artifact').value);
  $('radio-defaults-editor').hidden=!supported;
  $('radio-defaults-load').textContent=draft?.inspection?'Check selected build':'Load & check selected build';
  $('radio-preset').disabled=state.busy||locked||!supported;
  for(const id of ['radio-defaults-enabled','radio-defaults-apply',...radioDefaultsFields])$(id).disabled=state.busy||locked||!supported||(radioDefaultsFields.includes(id)&&!$('radio-defaults-enabled').checked);
  for(const id of ['media-mesh-preset','media-mesh-cross',...mediaMeshFields])$(id).disabled=state.busy||locked||!supported||(mediaMeshFields.includes(id)&&$('media-mesh-preset').value!=='custom');
  $('media-mesh-cross').disabled ||= $('media-mesh-preset').value!=='custom';
  $('media-mesh-custom').hidden=$('media-mesh-preset').value!=='custom';
  const legacy=draft?.inspection?.version===1;
  $('radio-defaults-usb-option').hidden=!legacy||!$('radio-defaults-enabled').checked;
  $('radio-defaults-usb').disabled=state.busy||locked||!supported||$('radio-defaults-usb-option').hidden;
  $('radio-defaults-enable-label').textContent=legacy?'Customize primary radio settings':editable?'Customize factory radio defaults':'Set primary radio after flashing';
  $('radio-defaults-preamble-label').textContent=editable?'Preamble symbols (0 = auto)':'Preamble symbols (blank = firmware default, 0 = auto)';
  $('radio-defaults-apply').disabled ||= !draft?.dirty;
  $('radio-defaults').classList.toggle('pending',!!draft?.dirty);
  if(draft?.dirty){$('radio-defaults-status').textContent='Settings changed. Click Use these settings before continuing.';for(const id of ['prepare','flash'])$(id).disabled=true;}
  else if(!draft)$('radio-defaults-status').textContent='Load a build to choose primary radio and MediaMesh settings. No radio is accessed by this check.';
  $('radio-defaults-provenance').hidden=!draft?.provenance;
  $('radio-defaults-provenance').textContent=draft?.provenance?`Original/source SHA-256: ${draft.sourceSha256}\nCustomized image SHA-256: ${state.pkg?.sha256}`:'';
  $('radio-defaults-download').hidden=!draft?.provenance;$('radio-defaults-recovery-hint').hidden=!draft?.provenance;
  $('radio-defaults-download').disabled=state.busy||!!draft?.dirty||!draft?.customizedBytes;
}
function fillRadioDefaults(settings){
  $('radio-defaults-enabled').checked=settings?.enabled===true;
  $('radio-defaults-usb').checked=!!state.radioDefaults?.postFlashPlan?.primary;
  $('radio-defaults-frequency').value=settings?.enabled?String(settings.frequencyHz/1e6):'';
  $('radio-defaults-bandwidth').value=String(settings?.enabled?settings.bandwidthHz:125000);
  $('radio-defaults-sf').value=String(settings?.enabled?settings.spreadingFactor:7);
  $('radio-defaults-cr').value=String(settings?.enabled?settings.codingRate:5);
  $('radio-defaults-preamble').value=settings?.enabled?(settings.preambleSymbols===null?'':String(settings.preambleSymbols)):'0';
  $('radio-defaults-power').value=settings?.enabled&&settings.txPowerDbm!==null?String(settings.txPowerDbm):'';
}
function radioPresetLabel(preset) {
  return `${preset.title} · ${preset.frequencyHz / 1e6} MHz / ${preset.bandwidthHz / 1000} kHz / SF${preset.spreadingFactor} / CR4/${preset.codingRate}`;
}
function setRadioPresetOptions(id, presets, placeholder = new Option('Custom', 'custom')) {
  const select = $(id), prior = select.value;
  select.replaceChildren(placeholder, ...presets.map(preset => new Option(radioPresetLabel(preset), preset.id)));
  if ([...select.options].some(option => option.value === prior)) select.value = prior;
}
const radioPresetLocationHelp = 'The flasher uses approximate IP location to suggest presets when this control comes into view.';
function refreshRadioPresetSuggestions(selectId, hintId) {
  const options = [...$(selectId).options];
  const optionIds = new Set(options.map(option => option.value));
  const presets = (state.radioPresets ?? []).filter(preset => optionIds.has(preset.id));
  const presetsById = new Map(presets.map(preset => [preset.id, preset]));
  const usingIp = Boolean(presetIpLocation?.countryCode);
  const timezoneSuggestions = browserTimezonePresetSuggestions(presets);
  const timezoneIds = new Set(timezoneSuggestions.map(preset => preset.id));
  const ipSuggestions = usingIp ? ipLocationPresetSuggestions(presets, presetIpLocation) : [];
  const shared = ipSuggestions.filter(preset => timezoneIds.has(preset.id));
  const suggestions = usingIp ? [...shared, ...ipSuggestions.filter(preset => !timezoneIds.has(preset.id))] : timezoneSuggestions;
  const suggestedIds = new Set(suggestions.map(preset => preset.id));
  for (const option of options) {
    const preset = presetsById.get(option.value);
    if (preset) option.text = radioPresetLabel(preset) + (suggestedIds.has(preset.id) ? ' · Suggested' : '');
  }
  const hint = $(hintId);
  const names = suggestions.map(preset => preset.title).join(', ');
  if (!names) {
    hint.textContent = usingIp && presets.length
      ? 'No preset suggestion for this approximate IP location. Choose the preset used by your local mesh.'
      : radioPresetLocationHelp;
    return {suggestions,basis:''};
  }
  hint.textContent = usingIp
    ? `Possible presets based on approximate IP location: ${names}. Choose the preset used by your local mesh.`
    : `Possible presets based on this browser's time zone: ${names}. A time zone does not identify your location. Choose the correct local preset above.`;
  return {suggestions,basis:usingIp?(shared.length?'approximate IP location and browser time zone':'approximate IP location'):'browser time zone'};
}
async function inspectSelectedRadioDefaults(){
  if(wadameshSelected())fail('Configure Wadamesh TAK radio and MediaMesh settings on the device. MeshCore USB settings are not applied to this standalone firmware.');
  if(radioDefaultsLocked())fail('Finish the current device operation before changing firmware defaults.');
  if(!state.pkg&&$('artifact').value)await fetchSelectedFirmware();
  const draft=state.radioDefaults;if(!draft||!state.pkg)fail('Load an exact firmware build first.');
  if(draft.dirty)fail('Apply the edited defaults before checking another build.');
  const inspection=inspectRadioDefaults(draft.name,draft.bytes);draft.inspection=inspection;
  fillRadioDefaults(draft.appliedSettings||inspection.settings);
  if(!inspection.supported&&!draft.appliedSettings)$('radio-defaults-preamble').value='';
  const status=$('radio-defaults-status');
  if(draft.postFlashPlan?.primary)status.textContent='Primary radio settings queued for USB after startup verification.';
  else if(!inspection.supported)status.textContent=radioSettingsAvailable()?'This image stays unchanged. Selected settings will be applied over USB after startup verification.':(inspection.reason||'This component cannot configure application radio settings.');
  else if(draft.provenance)status.textContent='Custom defaults are included. Saved settings still take precedence.';
  else status.textContent=inspection.version===2?'Factory presets keep the LoRa update base unchanged.':'This build supports editable factory defaults. Embedding a preset changes the LoRa update base.';
  if(radioSettingsAvailable()){
    if(!state.radioPresets){
      $('radio-preset-status').textContent='Loading community radio presets… (up to 5 seconds)';
      const loaded=await loadRadioPresets();
      state.radioPresets=loaded.presets;
      state.radioPresetsWarning=loaded.warning;
      state.radioPresetsSource=loaded.source;
    }
    if(state.radioDefaults!==draft||!radioSettingsAvailable())return;
    setRadioPresetOptions('radio-preset', state.radioPresets);
    refreshRadioPresetSuggestions('radio-preset', 'radio-preset-location');
    $('radio-preset-status').textContent=state.radioPresetsWarning||'Community presets from api.meshcore.nz. Confirm the correct settings for your radio and region.';
  }
}
function editRadioDefaults(){
  const draft=state.radioDefaults;
  if(state.busy||radioDefaultsLocked()||!radioSettingsAvailable())return;
  draft.dirty=true;state.postFlashSettingsApproval=null;state.postFlashSettingsResult=null;state.plan=null;state.backupApproved=null;state.nrfPrepareResume=null;state.generation++;
  controls();
}
function chooseRadioPreset(){
  if(state.busy||radioDefaultsLocked()||!radioSettingsAvailable())return;
  const preset=state.radioPresets?.find(p=>p.id===$('radio-preset').value);
  if(preset){
    $('radio-defaults-enabled').checked=true;
    for(const [id,value]of [['frequency',preset.frequencyHz/1e6],['bandwidth',preset.bandwidthHz],['sf',preset.spreadingFactor],['cr',preset.codingRate]])$('radio-defaults-'+id).value=String(value);
    $('radio-preset-status').textContent=[`${preset.title}: radio values filled for review.`,preset.notes].filter(Boolean).join(' ');
  }
  editRadioDefaults();
}
async function applyRadioDefaults(){
  if(radioDefaultsLocked())fail('Finish the current device operation before changing firmware defaults.');
  const draft=state.radioDefaults;if(!radioSettingsAvailable()||!draft.dirty)fail('Check this firmware and choose its settings first.');
  const number=id=>{const value=$(id).value.trim();if(!value)fail('Enter a radio frequency and all required settings.');return Number(value);};
  const enabled=$('radio-defaults-enabled').checked;
  const frequencyMHz=enabled?number('radio-defaults-frequency'):0,frequencyHz=Math.round(frequencyMHz*1e6);
  if(enabled&&(!Number.isFinite(frequencyMHz)||Math.abs(frequencyHz/1e6-frequencyMHz)>1e-9))fail('Frequency supports a whole number of Hz (up to six decimal places in MHz).');
  const editable=useFactoryDefaults(draft.inspection);
  const settings={enabled,frequencyHz,bandwidthHz:enabled?number('radio-defaults-bandwidth'):0,spreadingFactor:enabled?number('radio-defaults-sf'):0,codingRate:enabled?number('radio-defaults-cr'):0,preambleSymbols:enabled?(!editable&&$('radio-defaults-preamble').value.trim()===''?null:number('radio-defaults-preamble')):0,txPowerDbm:enabled&&$('radio-defaults-power').value.trim()!==''?number('radio-defaults-power'):null};
  const preset=$('media-mesh-preset').value,cross=$('media-mesh-cross').value;
  const mediaMesh=preset==='custom'?{preset,cross,frequencyHz:Math.round(number('media-mesh-frequency')*1e6),bandwidthHz:number('media-mesh-bandwidth'),spreadingFactor:number('media-mesh-sf'),codingRate:number('media-mesh-cr'),mode:$('media-mesh-mode').value,preambleSymbols:number('media-mesh-preamble')}:{preset,cross};
  const postFlashPlan=createPostFlashSettingsPlan({primary:enabled&&!editable?settings:null,mediaMesh});
  const originalHash=hash(draft.bytes);if(originalHash!==draft.sourceSha256)fail('Original firmware changed. Load it again before customizing.');
  const customized=enabled&&editable?customizeRadioDefaults(draft.name,draft.bytes,settings,{expectedSourceSha256:draft.sourceSha256}):null;
  const bytes=customized?.bytes||draft.bytes,pkg=inspectFirmware(draft.name,bytes);
  if(state.radioDefaults!==draft||radioDefaultsLocked())fail('Firmware selection changed. No defaults were applied.');
  await closeEsp();
  if(state.radioDefaults!==draft||radioDefaultsLocked())fail('Firmware selection changed. No defaults were applied.');
  state.pkg=pkg;state.plan=null;state.backupApproved=null;state.finishedFirmware=null;state.generation++;
  draft.appliedSettings=enabled?(customized?.settings||settings):draft.inspection.settings;draft.dirty=false;
  draft.postFlashPlan=postFlashPlan.primary||postFlashPlan.mediaMesh.preset!=='unchanged'||postFlashPlan.mediaMesh.cross!=='unchanged'?postFlashPlan:null;
  draft.provenance=pkg.sha256!==draft.sourceSha256?customized.provenance:null;
  draft.customizedBytes=draft.provenance?bytes.slice():null;
  setAutomaticSha(pkg.sha256,pkg.name);
  $('image-sha').textContent=pkg.sha256;$('image-size').textContent=size(bytes.length);
  refreshFirmwareWarnings();
  $('radio-defaults-status').textContent=draft.postFlashPlan?'Settings queued for after flashing and startup verification. Keep this tab open and reconnect the application port when asked.':draft.provenance?'Custom defaults are included. Saved settings still take precedence.':'Original firmware restored. No browser customization is included.';
  log(draft.provenance?`Customized radio defaults locally. Source SHA-256 ${draft.sourceSha256}; image SHA-256 ${pkg.sha256}. Saved settings are not overwritten.`:'Original firmware bytes restored.');
  notice('Radio settings ready. Nothing has been written to the radio.');
}
const quickSettingButtons=['quick-logging-on','quick-logging-off','quick-wifi-status','quick-wifi-on','quick-wifi-off','quick-wifi-ota-ap','quick-name-save','quick-password-save','quick-wifi-save'];
const quickSettingFields=['quick-name','quick-admin-password','quick-wifi-ssid','quick-wifi-password'];
const quickPasswordControls=[['quick-admin-password','quick-admin-password-toggle','admin password'],['quick-wifi-password','quick-wifi-password-toggle','Wi-Fi password']];
function setQuickPasswordVisibility(fieldId,shown){
  const [,toggleId,label]=quickPasswordControls.find(([id])=>id===fieldId);
  $(fieldId).setAttribute('type',shown?'text':'password');
  $(toggleId).textContent=shown?'Hide':'Show';
  $(toggleId).setAttribute('aria-pressed',String(shown));
  $(toggleId).setAttribute('aria-label',`${shown?'Hide':'Show'} ${label}`);
}
for(const [fieldId,toggleId] of quickPasswordControls)$(toggleId).onclick=()=>setQuickPasswordVisibility(fieldId,$(fieldId).getAttribute('type')!=='text');
const nextStepScroller=createNextStepScroller({window,document});
let nextStepScrolling=true;
$('skip-backup').checked=false;
$('show-all-nrf').checked=false;
$('show-all-esp').checked=false;
const bootloaderBackupKey='meshfirmware.bootloaderBackup';
try{
  const saved=JSON.parse(sessionStorage.getItem(bootloaderBackupKey)||'null');
  if(saved&&['prepared','reinstall','verify','restore'].includes(saved.phase)&&
    /^[a-f0-9]{64}$/.test(saved.bootloaderSha)&&typeof saved.hardware==='string'&&saved.hardware&&
    typeof saved.applicationName==='string'&&httpsUrl(saved.applicationUrl)===saved.applicationUrl&&
    (saved.phase!=='verify'||/^[a-f0-9]{64}$/.test(saved.applicationSha))&&
    (saved.phase!=='restore'||/^[a-f0-9]{64}$/.test(saved.targetPublicKey))&&
    verifyBackup(saved.archive).role==='companion')state.bootloaderBackup=saved;
}catch{/* A stale or invalid browser backup grants no restore access. */}
try { const pending=JSON.parse(localStorage.getItem('meshfirmware.pendingMigration') || 'null'); if(pending && /^[a-f0-9:]{17}$/i.test(pending.mac) && /^[a-f0-9]{64}$/.test(pending.sha256)) state.migration=pending; } catch { /* The worker still fails closed on any actual NVS migration state. */ }
for(const [key,field] of [['meshfirmware.nrfRecovery','recovery'],['meshfirmware.verifyApplication','verification']])try{const saved=JSON.parse(localStorage.getItem(key)||'null');if(saved&&/^[a-f0-9]{64}$/.test(saved.sha256))state[field]=field==='recovery'?{...saved,phase:'reselect-dfu',eraseComplete:saved.eraseComplete===true}:saved;}catch{}
try{const saved=JSON.parse(localStorage.getItem('meshfirmware.espRecovery')||'null');if(saved)state.espRecovery=validateEspWriteRecovery(saved);}catch{/* Invalid retry state never authorizes a write. */}
// Restore only an already pending, hash-bound recovery's display mode, never a
// general erase preference. New pages default to Update unless linked explicitly.
if(state.recovery||state.espRecovery?.merged)state.installMode='install';
// Navigation Timing reports both ordinary and cache-bypassing refreshes as
// reload. Reset only catalog preferences, never an unfinished device workflow.
let resetSavedSelectionsOnLoad=false;
try{resetSavedSelectionsOnLoad=!continuingDeviceFlow()&&window.performance?.getEntriesByType?.('navigation')?.[0]?.type==='reload';}catch{}
if(resetSavedSelectionsOnLoad)try{localStorage.removeItem('meshfirmware.selections');}catch{}
// Exact bootloader IDs shared with the native classifier. Never match a broad
// vendor/product range: nearby application IDs must still be probed normally.
const dfuIds = new Set(nrfDfuUsbIds);
const portId = port => { const info = port?.getInfo() || {}; return info.usbVendorId === undefined ? 'USB serial' : [info.usbVendorId,info.usbProductId].map(n => n.toString(16).padStart(4,'0')).join(':'); };
const size = bytes => `${(bytes / (1 << 20)).toFixed(2)} MiB`;
function syncFlashConsole({follow=false}={}){
  if(!state.flashProgress&&!state.flashResult)return;
  const output=$('flash-progress-log'),previousTop=Number(output.scrollTop)||0;
  const atBottom=follow||!Number.isFinite(output.clientHeight)||output.scrollHeight-previousTop-output.clientHeight<=24;
  output.textContent=$('log').textContent.slice(-32000);
  output.scrollTop=atBottom?output.scrollHeight:previousTop;
}
function log(message) { $('log').textContent = ($('log').textContent + '\n' + String(message).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'')).slice(-100000); $('log').scrollTop = $('log').scrollHeight; syncFlashConsole(); }
function notice(message, error = false) { $('notice').textContent = message; $('notice').classList.toggle('error',error); }
function clearApplicationDetection(detection=state.applicationDetection){
  if(state.applicationDetection!==detection)return;
  state.applicationDetection=null;$('detection-status').hidden=true;$('detection-stage').textContent='';$('detection-timer').hidden=true;$('detection-timer').textContent='';$('detection-timer').removeAttribute('aria-label');
}
function applicationDetectionProgress(assertCurrent,{afterTransfer=false}={}){
  const detection={port:state.port,generation:state.generation};state.applicationDetection=detection;let observedStartup=false;
  const showMessage=message=>{notice(message);$('progress-label').textContent=message;if($('flash-progress-dialog').open)$('flash-progress-stage').textContent=message;};
  const onProgress=({stage,elapsedSeconds=0,timeoutSeconds=25})=>{
    if(state.applicationDetection!==detection)return;assertCurrent();
    const opening=stage==='opening',startup=stage==='startup',meshtastic=stage==='meshtastic',timed=opening||startup||meshtastic;
    $('detection-status').hidden=false;$('detection-stage').textContent=opening?'Retrying the selected application USB port…':startup?'Waiting for radio startup…':meshtastic?'Checking Meshtastic…':'Checking MeshCore…';
    $('detection-timer').hidden=!timed;$('detection-timer').textContent=timed?`${elapsedSeconds}s / ${timeoutSeconds}s`:'';
    if(timed)$('detection-timer').setAttribute('aria-label',`${elapsedSeconds} seconds elapsed; ${timeoutSeconds} second ${startup?'startup readiness ':''}limit`);
    else $('detection-timer').removeAttribute('aria-label');
    if(startup){
      observedStartup=true;
      showMessage(afterTransfer
        ?`Waiting for the flashed radio to answer over USB (${elapsedSeconds}s / ${timeoutSeconds}s). First startup can take a moment.`
        :`Opening USB restarted the radio. Waiting for its USB API: ${elapsedSeconds}s / ${timeoutSeconds}s. Read-only checks stop as soon as it answers; no additional reset or firmware write is sent.`);
    }
  };
  return {onProgress,finish(answered=false){
    if(state.applicationDetection!==detection)return;
    try{assertCurrent();}catch{clearApplicationDetection(detection);return;}
    if(observedStartup)showMessage(answered?'The radio USB API answered. Checking the running application…':'Radio startup readiness check stopped.');
    clearApplicationDetection(detection);
  }};
}
function progress(value, message, options) {
  $('progress').hidden=false;$('progress-label').hidden=false;
  $('progress').value = value; $('progress-label').textContent = message;
  if(state.flashProgress)renderFlashProgress(value,message,options);
}
function syncFlashStop(){
  const available=!!state.flashProgress&&!!state.migrationApproval;
  $('flash-stop-auto').hidden=!available;$('flash-stop-auto').disabled=!available;$('flash-stop-auto-note').hidden=!available;
}
function activationReconnect(){
  const transfer=state.flashProgress;
  return navigator.serial?.requestPort&&transfer?.transferAcknowledged&&transfer.usbDisconnected?transfer.reconnect:null;
}
function syncFlashReconnect(){
  const reconnect=activationReconnect();
  const complete=!!(navigator.serial?.requestPort&&!state.busy&&state.flashResult?.reconnect&&state.verification&&!state.autoVerificationRunning);
  const bootloader=state.flashResult?.bootloader;
  const wireless=!!(navigator.bluetooth?.requestDevice&&!state.busy&&(bootloader||(state.flashResult?.wireless&&canVerifyWireless())));
  const button=$('flash-progress-reconnect');
  button.hidden=!reconnect&&!complete&&!wireless;
  button.disabled=button.hidden||!!(reconnect?.request||reconnect?.applicationPort);
  button.textContent=bootloader?'Reconnect & verify bootloader':wireless?$('reconnect-wireless').textContent:pendingMergedCompanionRestore()?'Reconnect to restore settings':'Reconnect to verify';
}
function syncDfuActivationNotice(transfer){
  if(!transfer?.transferAcknowledged)return;
  const message=transfer.reconnect?.message||(transfer.reconnect?.applicationPort?'Application USB port selected. Verification will start as soon as activation finishes.':transfer.usbDisconnected
    ?'The DFU USB port disconnected during activation. Keep USB and power connected while activation finishes.'
    :'Firmware transferred. Activation is still in progress. Keep USB and power connected.');
  if(transfer.dismissed)notice(message);
  else{
    $('flash-progress-close').hidden=false;
    $('flash-progress-close').disabled=false;
    $('flash-progress-warning').textContent=message;
  }
  if(transfer.reconnect)updateReconnectCallout();
}
function renderFlashProgress(value,message,{complete=false,transferAcknowledged=false,preparing=false,secondsRemaining=0}={}){
  const fraction=Number.isFinite(value)?Math.max(0,Math.min(1,value)):0;
  // A transport callback can reach 1 before its final readback or ACK.
  const shown=complete||transferAcknowledged?1:Math.min(.99,fraction);
  const bar=$('flash-progress'),percent=$('flash-progress-percent'),countdown=$('flash-progress-countdown');
  bar.setAttribute('aria-label',preparing?'Firmware preparation in progress':'Firmware transfer progress');
  if(preparing)bar.removeAttribute('value');
  else bar.value=shown;
  percent.hidden=preparing;
  percent.textContent=shown>0&&shown<.01?'<1%':Math.floor(shown*100)+'%';
  countdown.hidden=!preparing||secondsRemaining<=0;
  countdown.textContent=countdown.hidden?'':`${secondsRemaining}s`;
  if(!countdown.hidden)countdown.setAttribute('aria-label',`${secondsRemaining} ${secondsRemaining===1?'second':'seconds'} remaining`);
  const stage=complete?(state.flashProgress?.completionPhase==='erase'?'Erase utility transfer finished. MeshCore has NOT been installed yet.':'Transfer stage finished. Application startup remains unverified.'):fraction>=1&&!transferAcknowledged?'Finishing the transfer and final checks…':String(message||'Preparing firmware transfer…');
  if($('flash-progress-stage').textContent!==stage){$('flash-progress-stage').textContent=stage;log(stage);}
  if(transferAcknowledged&&state.flashProgress){
    state.flashProgress.transferAcknowledged=true;
    syncDfuActivationNotice(state.flashProgress);
  }
  syncFlashStop();
}
function closeFlashResult(){
  const transfer=state.flashProgress,dialog=$('flash-progress-dialog');
  if(transfer){
    if(!transfer.transferAcknowledged||!dialog.open)return;
    transfer.dismissed=true;
    dialog.close();
    syncDfuActivationNotice(transfer);
    return;
  }
  if(!state.flashResult)return;
  state.flashResult=null;$('flash-progress-close').hidden=true;$('flash-progress-close').disabled=true;
  if(dialog.open)dialog.close();
  updatePostFlashAdvice();updateNextAction();
}
function updatePostFlashAdvice(){
  const result=state.flashResult;
  const message=!state.flashProgress&&!state.recovery&&!state.migration&&!state.espRecovery
    ?flashCompletionAdvice(result||state.verification||state.finishedFirmware):'';
  $('post-flash-advice').textContent=message;$('post-flash-advice').hidden=!message;
}
function flashCompletionAdvice(result){
  if(!result||result.failed||result.completionPhase==='erase')return '';
  return [!result.verified&&!result.applicationVerified?result.startupAdvice:'',result.completionAdvice].filter(Boolean).join(' ');
}
function isMergedEspInstall(pkg){
  return pkg?.architecture==='esp32'&&!pkg.expert&&pkg.merged===true&&state.plan?.merged===true&&state.plan.sha256===pkg.sha256;
}
function firstStartupAdvice(pkg){
  if(!pkg||pkg.expert||pkg.erase)return '';
  const slotAdvice=inactiveEspSlotAdvice();if(slotAdvice)return slotAdvice;
  if(wadameshSelected())return WADAMESH_STARTUP_NOTICE;
  const erasedNrf=pkg.architecture==='nrf52'&&pkg.kind==='application'&&state.recovery?.phase==='final'&&state.recovery.eraseComplete===true&&state.recovery.sha256===pkg.sha256;
  const erasedEsp=isMergedEspInstall(pkg);
  if(erasedNrf||erasedEsp)return 'First startup may create a new private identity and initialize storage. Give the radio time to start, then reconnect its application USB port to verify.';
  if(pkg.architecture==='nrf52'&&pkg.kind==='application'&&state.item?.hardware==='Seeed Studio Xiao nRF52 WIO'&&state.item.name===pkg.name&&(!state.device?.publicKey||isNonMeshCore())){
    return 'On its first MeshCore startup, the XIAO may need time to prepare storage and create its identity. Reconnect its application USB port to verify startup.';
  }
  return '';
}
function markFlashResultStartupVerified(expected){
  const result=state.flashResult,dialog=$('flash-progress-dialog');
  if(state.flashProgress||!dialog.open||!result||result.failed||result.completionPhase==='erase'||!result.sha256||result.sha256!==expected.sha256)return;
  result.applicationVerified=true;
  $('flash-progress-title').textContent='DONE';
  $('flash-progress-stage').textContent='Application startup verified.';
  $('flash-progress-warning').textContent='Firmware transfer and application startup verified. Close this window to continue.';
  const advice=flashCompletionAdvice(result);$('flash-progress-advice').textContent=advice;$('flash-progress-advice').hidden=!advice;
}
function flashTransferStats(){
  const output=$('flash-progress-rate');
  output.hidden=true;output.textContent='';
  let startedAt,firstOffset,offset,total,acknowledgedAt,timer,lastRender=-Infinity;
  function render(finished=false){
    const now=performance.now(),elapsed=(finished?now:acknowledgedAt)-startedAt;
    const sent=offset-firstOffset;
    if(!(sent>0&&elapsed>0)){
      output.hidden=true;output.textContent='';
      return;
    }
    let estimate='';
    if(!finished&&offset<total&&elapsed>=1000&&now-acknowledgedAt<8000){
      // Count down from the last measured rate, and recompute on each receipt.
      const seconds=Math.ceil(((total-offset)*elapsed/sent-(now-acknowledgedAt))/1000);
      if(seconds>0){
        const minutes=Math.floor(seconds/60);
        const remaining=minutes?`${minutes}m ${seconds%60}s`:`${seconds}s`;
        estimate=` · About ${remaining} left`;
      }
    }
    output.textContent=`${(sent*8/elapsed).toFixed(1)} kbps average${estimate}`;
    output.hidden=false;
    lastRender=now;
  }
  return {record(confirmedBytes,totalBytes){
    const now=performance.now();
    if(startedAt===undefined){
      startedAt=now;firstOffset=confirmedBytes;
      timer=setInterval(render,1000);
    }
    total=totalBytes;
    if(confirmedBytes!==offset){
      firstOffset=Math.min(firstOffset,confirmedBytes);
      offset=confirmedBytes;acknowledgedAt=now;
    }
    if(offset===total||now-lastRender>=250)render();
  },stop(){
    if(timer!==undefined){
      clearInterval(timer);
      render(true);
    }
  }};
}
async function withFlashProgress(name,initialStage,callback,{keepOpen=true,completionAdvice='',failureAdvice='',startupAdvice='',completionPhase='transfer',nextFirmwareName='',sha256=null,reconnect=null}={}){
  if(state.flashProgress)fail('Another firmware transfer is already active.');
  const transfer={name,completionAdvice,startupAdvice,reconnect,completionPhase:completionPhase==='erase'?'erase':'transfer',sha256:typeof sha256==='string'&&/^[a-f0-9]{64}$/.test(sha256)?sha256:null},dialog=$('flash-progress-dialog');state.flashProgress=transfer;state.flashResult=null;let complete=false;
  const stats=flashTransferStats();
  try{
    dialog.classList.toggle('flash-complete',false);dialog.classList.toggle('flash-result-error',false);dialog.setAttribute('closedby','none');
    $('flash-progress-title').textContent='Flashing firmware';$('flash-progress-warning').textContent='Keep this tab open. Do not unplug the radio or turn off power.';
    $('flash-progress-advice').hidden=true;$('flash-progress-advice').textContent='';updatePostFlashAdvice();
    $('flash-progress-close').textContent='Close';$('flash-progress-close').hidden=true;$('flash-progress-close').disabled=true;
    syncFlashReconnect();
    $('flash-progress-file').textContent=name;progress(0,initialStage);setNextAction(null);
    if(!dialog.open)dialog.showModal();syncFlashConsole({follow:true});
    const result=await callback(stats.record);
    $('progress').value=1;renderFlashProgress(1,'',{complete:true});complete=true;
    if(transfer.dismissed)notice($('flash-progress-stage').textContent);
    else if(keepOpen){
      state.flashResult=transfer;dialog.classList.toggle('flash-complete',true);dialog.setAttribute('closedby','closerequest');
      $('flash-progress-title').textContent=transfer.completionPhase==='erase'?'DONE — ERASE STEP ONLY':'DONE';
      $('flash-progress-warning').textContent=transfer.completionPhase==='erase'?`Keep USB connected. Close this window, choose the SAME radio’s DFU USB port, then follow the highlighted button to install the retained firmware${nextFirmwareName?': '+nextFirmwareName:'.'}`:'Firmware transfer completed. Close this window to return to the flasher. Application startup is checked separately; keep the radio powered for any remaining steps.';
      $('flash-progress-close').textContent=transfer.completionPhase==='erase'?'Close — continue installation':'Done';
      const advice=flashCompletionAdvice(transfer);$('flash-progress-advice').textContent=advice;$('flash-progress-advice').hidden=!advice;
      if(advice)log(advice);
      $('flash-progress-close').hidden=false;$('flash-progress-close').disabled=false;
      dialog.scrollTop=0;
    }
    return result;
  }catch(error){
    if(failureAdvice&&dialog.open&&!transfer.dismissed){
      transfer.failed=true;state.flashResult=transfer;
      dialog.classList.toggle('flash-result-error',true);dialog.setAttribute('closedby','closerequest');
      $('flash-progress-title').textContent=transfer.bootloader||transfer.wireless?'Update unconfirmed':'Firmware transfer stopped';
      $('flash-progress-stage').textContent=error.message||String(error);
      $('flash-progress-warning').textContent=error.dfuUnconfirmed&&transfer.wireless
        ?'Keep the radio powered. Reconnect to the running app to check the version. If it stays in DFU, close this window and resume the same update.'
        :failureAdvice;
      $('flash-progress-close').hidden=false;$('flash-progress-close').disabled=false;
      dialog.scrollTop=0;
    }
    throw error;
  }finally{
    stats.stop();
    if(state.flashProgress===transfer){
      state.flashProgress=null;syncFlashStop();
      if((!complete&&!transfer.failed)||!keepOpen){state.flashResult=null;try{if(dialog.open)dialog.close();}catch(error){log(`Progress window close: ${error.message}`);}}
      updatePostFlashAdvice();updateNextAction();
      syncFlashReconnect();
    }
  }
}
const readinessError=error=>!/permission|denied|not.?allowed|security/i.test(`${error.name} ${error.message}`)&&/timeout|timed out|no response|did not|disconnect|not.?found|network|not open|unavailable|failed to connect|no serial data|invalid head of packet/i.test(`${error.name} ${error.message}`);
function revokeMigrationAutomation(reason=''){
  const approval=state.migrationApproval;if(approval)approval.revoke();
  state.migrationApproval=null;state.approvalPort=null;state.approvalResetPort=null;state.approvalResumeRequested=null;
  if(approval&&reason)log(reason);
}
function revealPanel(id) {
  const target=$(id);
  for(let panel=target;panel;panel=panel.parentElement)if(panel===target||panel.tagName==='DETAILS'){panel.hidden=false;panel.open=true;}
}
function openLinkedPanel() {
  const id=window.location?.hash?.slice(1);
  if(id==='display-font'){
    revealPanel(id);
    syncFontControls(state.radioDefaults,radioDefaultsLocked());
    $(id).scrollIntoView?.({block:'start'});
    return;
  }
  if(!$('display-font').hidden)syncFontControls(state.radioDefaults,radioDefaultsLocked());
  // Leave visibility to the browser capability and connection checks.
  if(id==='bluetooth-dfu-modes')$('bluetooth-dfu-modes').open=true;
  // Only known tool links are expanded; arbitrary fragments are not selectors.
  if(['firmware-choices','backups','console','capabilities','advanced-options','esp32-boot-loop','reader-books','pet-tracking','check-uf2'].includes(id))revealPanel(id);
}
function installModeLocked(){
  return !!(state.migrationApproval||state.migration||state.recovery||state.espRecovery||state.verification||state.plan?.written||(state.handoff&&!state.esp));
}
function missingCatalogErase() {
  if (state.installMode !== 'install' || continuingDeviceFlow() || state.plan || $('erase-file').files[0]) return null;
  const item = state.pkg ? state.item : $('artifact').value !== '' ? state.items[Number($('artifact').value)] : null;
  if (state.pkg && (state.pkg.architecture !== 'nrf52' || state.pkg.kind !== 'application' || state.pkg.erase || state.pkg.expert)) return null;
  return item?.architecture === 'nrf52' && Array.isArray(item.erase) && !item.erase.length ? item : null;
}
function muziBaseModel(name) {
  return /^muzi\s*(?:works\s*)?(?:super\s*)?base(?:\s+(uno|duo))?$/i.exec(name?.trim() || '');
}
function syncInstallMode(){
  $('install-mode-update').checked=state.installMode==='update';$('install-mode-install').checked=state.installMode==='install';
  $('flash-action').value=state.installMode==='install'?'wipe':'update';
  const modeLabel=state.installMode==='install'?'install':'update';
  const dfuLabel=state.pkg?.architecture==='nrf52'||catalogArchitecture()==='nrf52'?' (DFU)':'';
  $('prepare-label').textContent=`Prepare ${modeLabel} only${dfuLabel}`;
  $('flash-label').textContent=state.recovery?'Review application only':state.installMode==='install'?'Review erase & install':state.pkg&&selectedBootloader(state.pkg)?'Review & flash bootloader':'Review & flash';
  const locked=installModeLocked();for(const id of ['install-mode-update','install-mode-install'])$(id).disabled=state.busy||locked;
  const component=state.pkg&&(state.pkg.expert||(state.pkg.architecture==='nrf52'&&(state.pkg.kind!=='application'||state.pkg.erase)));
  $('install-mode-hint').textContent=locked?(canStartNewRadio()?'Use Flash a new device to begin another update, or optionally verify the previous device.':'Finish the pending USB handoff, reset, recovery or migration before changing the installation mode. The original image and recovery checks are retained.'):component?'Advanced component/recovery file loaded. Its own board, offset and destructive-write checks still apply; this switch filters application builds.':state.installMode==='install'?'Erase & new install deletes node identity and settings. ESP32 uses a merged image; nRF52 validates an erase ZIP first, then writes the application after you reselect the same radio.':'Update writes the application without a whole-chip erase. Required partition migration is checked separately.';
  if(!locked&&!component&&wadameshSelected())$('install-mode-hint').textContent=state.installMode==='install'?'Wadamesh first install writes its merged image after whole-chip erase. Identity, contacts, channels and settings are deleted.':'Update requires an existing matching Wadamesh layout.';
  $('install-mode-hint').classList.toggle('mode-warning',state.installMode==='install'||!!component);
  const missing = missingCatalogErase();
  $('missing-erase').hidden = !missing;
  $('muzi-erase-help').hidden = !muziBaseModel(missing?.hardware);
  const hardware = $('hardware').value || state.item?.hardware || state.device?.model;
  const role = $('role').value || state.item?.role;
  $('muzi-model-downloads').hidden = !muziBaseModel(hardware) || (!!role && role !== 'companionFull');
  $('muzi-erase-usb').disabled = state.busy || !state.port || dfuIds.has(portId(state.port)) || $('already-bootloader').checked;
  if (missing) $('install-mode-hint').textContent = 'This build has no published erase ZIP. See the recovery options under Installation.';
  $('install-mode-hint').hidden=!locked&&!missing&&state.installMode!=='install'&&!wadameshSelected()&&
    (!component||!!loadedBluetoothBootloader()?.board);
}
function applyWadameshInstallDefault({explicitMode=false,port=state.port}={}){
  if(!isWadamesh($('provider').value)||explicitMode||installModeLocked())return;
  // An identified running TAK device is already installed; keep the update
  // path unless the user explicitly chose an erase/new installation.
  if(isRunningWadameshTak(state.device)){
    if(installModeSource?.kind==='provider'){state.installMode='update';installModeSource=null;syncInstallMode();}
    return;
  }
  state.installMode='install';installModeSource={kind:'provider',port};syncInstallMode();
}
function applyDefaultProvider(hardware=$('hardware').value){
  // Only defaults follow the board. A deliberate provider or shared selection
  // stays authoritative, and a pending operation retains its original image.
  if(state.manualSelections.provider||$('provider').value==='Custom'||state.pkg||state.esp||installModeLocked()||continuingDeviceFlow())return;
  const provider=defaultFirmwareProvider({items:state.items,device:state.device||{},hardware,role:state.manualSelections.role,version:state.manualSelections.version,architecture:catalogArchitecture()});
  if($('provider').value===provider){
    if(isWadamesh(provider)){
      const priorMode=state.installMode;
      applyWadameshInstallDefault({automatic:true,explicitMode:installModeSource?.kind==='manual'});
      if(state.installMode!==priorMode)filterCatalog('provider');
    }
    return;
  }
  // Detection can change the architecture scope before controls have rebuilt
  // the provider menu (for example nRF52 -> ESP32 on the next radio).
  if(![...$('provider').options].some(option=>option.value===provider))filterCatalog('project');
  $('provider').value=[...$('provider').options].some(option=>option.value===provider)?provider:'';
  for(const id of ['role','version'])if(!state.manualSelections[id])$(id).value='';
  if(isWadamesh(provider))applyWadameshInstallDefault({automatic:true,explicitMode:installModeSource?.kind==='manual'});
  else if(installModeSource?.kind==='provider'){state.installMode='update';installModeSource=null;syncInstallMode();}
  filterCatalog('provider');
}
function modePairKey(item){
  if(isWadamesh(item))return JSON.stringify([item.provider,item.hardware,item.role,item.version,item.wadameshBuild,item.requiredDisplay]);
  return catalogItemKey({...item,name:item.name.replace(/-merged(?=\.bin$)/i,''),url:'',sha256:undefined,action:'',artifactTitle:''});
}
async function setInstallMode(mode,{automatic=false}={}){
  if(!['update','install'].includes(mode))fail('Choose Update or Erase & new install.');
  if(mode===state.installMode){if(!installModeLocked())installModeSource={kind:automatic?(mode==='install'?'meshtastic':'meshcore'):'manual',port:state.port};return;}
  if(installModeLocked())fail(canStartNewRadio()?'Use Flash a new device to begin another update, or optionally verify the previous device.':'Finish the pending handoff, reset, recovery or migration before changing installation mode.');
  installModeSource={kind:automatic?(mode==='install'?'meshtastic':'meshcore'):'manual',port:state.port};
  const previous=$('artifact').value?state.items[Number($('artifact').value)]:state.item?.role?state.item:null;
  clearAutomaticSha();await clearFirmwareSelection();state.handoff=false;state.installMode=mode;syncInstallMode();
  const pairs=previous?state.items.map((item,index)=>({item,index})).filter(({item})=>matchesCatalogInstallMode(item,mode)&&modePairKey(item)===modePairKey(previous)):[];
  filterCatalog('project',{suggestedBuild:previous?(pairs.length===1?pairs[0].item:null):undefined});
  if(pairs.length===1&&[...$('artifact').options].some(option=>option.value===String(pairs[0].index))){
    $('artifact').value=String(pairs[0].index);updateDownload();updateFirmwareSelectionSummary({item:pairs[0].item});
  }else if(!previous&&!automatic&&$('auto-detect-board').checked)applyAutomaticSelections();
  else updateFirmwareSelectionSummary({reason:'Choose the exact build for this installation mode. No different screen, radio or storage profile was substituted.'});
  controls();
}
function assertInstallModePackage(pkg){
  // Existing continuation checks bind these flows to their original image.
  // Their recorded eraseComplete state, not a fresh mode choice, controls retry.
  if(state.recovery||state.migration||state.espRecovery)return;
  if(pkg.architecture==='esp32'&&!pkg.expert){
    if(pkg.merged&&state.installMode!=='install')fail('This is a merged erase/new install image. Select Erase & new install and load the matching build before preparing. No reset or write was sent.');
    if(!pkg.merged&&state.installMode==='install')fail('Erase & new install requires a validated merged ESP32 image, not an application-only update. Choose the matching merged build. No reset or write was sent.');
  }
  if(pkg.architecture==='uf2'&&state.installMode==='install')fail('Erase & new install is not supported by the UF2 drive-copy path. No erase is implied; use the board-specific recovery procedure.');
}
function updateStepGuidance(buildChoiceNeeded=false){
  let message;
  if(state.migrationApproval)message=state.busy?'Completing expansion and firmware automatically. Keep USB connected.':'Waiting for the same radio to reconnect.';
  else if(state.earlyUsbBackup?.reading)message='Reading the radio’s settings over USB.';
  else if(state.busy)message=state.port?'Keep USB connected. Follow the current prompt.':'Operation in progress. Follow the prompt and keep the radio powered.';
  else if(state.nrfDfuHelpVisible&&!$('nrf-dfu-help').hidden)message='DFU stopped. Review the recovery guidance before continuing.';
  else if(pendingMergedCompanionRestore())message='Reconnect the same Companion to verify startup and restore the saved settings.';
  else if(canStartNewRadio())message='Next: Flash a new device, or optionally verify the previous radio’s startup.';
  else if(state.verification)message=state.port?'Verify startup on the same radio.':'To verify startup, choose the same radio\'s application USB port.';
  else if(state.plan?.written)message='Transfer finished. Reset the radio to start the new firmware.';
  else if(state.recovery?.phase==='reselect-dfu'||(state.handoff&&!state.port))message='Keep USB connected and choose the same radio\'s new USB port.';
  else if(!$('detected-loader-action').hidden)message='Check the detected bootloader before choosing an update.';
  else if(state.wirelessDraft?.phase==='unverified')message='Reconnect to check which firmware is running.';
  else if(currentWifiCompanionUpdate()?.url)message='Join MeshCore-OTA in Wi-Fi settings, then open the radio update page.';
  else if(!state.port&&selectedWifiCompanionItem()&&wifiCompanionReady())message='Your settings backup downloads before Wi-Fi starts.';
  else if(state.wirelessDraft?.component==='bootloader')message='Reconnect to check the bootloader version.';
  else if(loadedBluetoothBootloader())message=$('update-firmware').disabled?'':'The flasher will try to back up settings before the bootloader update.';
  else if(state.wirelessDraft?.phase==='unconfirmed')message='Reconnect to check which firmware started.';
  else if(bluetoothDfuHandoff())message='Firmware prepared for Bluetooth update.';
  else if(state.wirelessDraft?.method==='bluetooth'&&state.wirelessDraft.phase==='handoff')message='';
  else if(state.wirelessDraft?.method==='bluetooth'&&canVerifyWireless())message=state.wirelessVerifyMessage?'':state.wirelessDraft.phase==='verified'?'Firmware startup verified.':'Bluetooth firmware transfer finished.';
  else if(state.bluetooth?.link.connected&&!state.port&&selectedSecureBleItem())message='Your settings backup downloads before the update.';
  else if(!state.port && navigator.bluetooth?.requestDevice && selectedSecureBleItem()) message='Connect the running radio, or select its bootloader if already in DFU.';
  else if(!state.port && navigator.bluetooth?.requestDevice) message='Connect your radio to get started.';
  else if(!navigator.serial && appleMobile)message='Open this flasher in Bluefy to update over Bluetooth.';
  else if(!navigator.serial && androidMobile)message='Open in Chrome, then tap Connect via Bluetooth.';
  else if(!state.port)message='Choose a USB port to identify your radio.';
  else if(useUsbUpdateButton())message='';
  else if(state.plan)message='Ready to review. Nothing is written until you confirm.';
  else if(state.finishedFirmware?.sha256===state.pkg?.sha256&&state.finishedFirmware)message=state.finishedFirmware.verified?'Application startup verified. No further flashing step is required.':'Transfer finished. Activation remains unverified; do not flash the same image again just to check startup.';
  else if(buildChoiceNeeded)message='Choose a firmware build to continue.';
  else if(!state.pkg&&!$('artifact').value)message='Choose the firmware for this radio.';
  else message='Review your selection before flashing.';
  $('step-guidance').textContent=message;
}
function updateArtifactChoiceHighlight(){
  const picker=$('artifact'),hasChoices=[...picker.options].some(option=>option.value!==''&&!option.disabled);
  const needed=!!state.port&&!state.busy&&!state.pkg&&!picker.value&&hasChoices&&!continuingDeviceFlow();
  $('artifact-field').classList.toggle('choice-required',needed);
  $('artifact-choice-hint').hidden=!needed;
  $('artifact-choice-hint').textContent=needed&&dfuIds.has(portId(state.port))&&$('hardware').value
    ?'In DFU. '+(!$('role').value?'Choose the radio’s role and application build.':'Choose the application build.')+' After a factory erase, use Update to finish installation.'
    :'Choose a firmware build to continue.';
  picker.setAttribute('aria-required',String(needed));
  if(needed)$('firmware-choices').open=true;
  return needed;
}
function updateReconnectCallout(){
  $('esp-reconnect-help').hidden=!(state.verification&&state.espStartup?.expected===state.verification&&state.espStartup.cycling);
  const waitingApproval=state.migrationApproval&&['waiting-rom','waiting-application'].includes(state.migrationApproval.phase);
  const application=!!state.verification||state.migrationApproval?.phase==='waiting-application';
  const mergedRestore=pendingMergedCompanionRestore();
  const nextDevice=canStartNewRadio()&&!mergedRestore,ready=nextDevice&&!state.busy;
  const verificationNeedsPort=application&&(!state.port||dfuIds.has(portId(state.port))||$('already-bootloader').checked)&&!state.esp&&!state.plan?.written;
  const nrfPrepareNeedsPort=!!state.nrfPrepareResume&&(!state.port||!dfuIds.has(portId(state.port)));
  const needed=!state.busy&&!nextDevice&&((!state.port&&!!(state.handoff||state.recovery||state.espRecovery||state.verification||state.migration||waitingApproval))||verificationNeedsPort||nrfPrepareNeedsPort);
  const verified=!state.busy&&!state.verification&&state.finishedFirmware?.verified&&(!state.pkg||state.finishedFirmware.sha256===state.pkg.sha256);
  const checking=state.autoVerificationRunning;
  $('start-new-radio').hidden=!state.verification;$('start-new-radio').disabled=state.busy||!canStartNewRadio();$('new-radio-hint').hidden=!state.verification;
  $('new-radio-hint').textContent=nextDevice?'Flash another device, or optionally verify the previous radio’s startup.':'Finish the pending write, reset, migration or recovery before changing radios.';
  $('flasher').classList.toggle('reconnect-needed',needed||checking);$('flasher').classList.toggle('verification-complete',!!verified);$('flasher').classList.toggle('next-device',ready);$('reconnect-callout').hidden=!(needed||checking||verified||ready);
  $('reconnect-callout').setAttribute('role',ready||verified?'status':'alert');$('reconnect-callout').setAttribute('aria-live',ready||verified?'polite':'assertive');
  $('reconnect-title').textContent=verified?'Firmware verified':checking?'Checking firmware startup…':ready?'Firmware transferred':application?'Firmware transferred — verify startup':'Select the same radio again';
  $('select-port-label').textContent=verified?'Flash a new device':checking?'Verifying firmware…':nextDevice?'Verify previous device (optional)':needed&&application?'Reconnect to verify firmware':needed?'Select the same radio again':state.port?'Change USB port':'Connect USB radio';
  const evidence=state.portLabelEvidence,device=evidence?.port===state.port&&evidence.device===state.device?state.device:null;
  const selected=state.port?[...new Set([device?.model,device?.name].filter(Boolean)),`USB ${portId(state.port)}${dfuIds.has(portId(state.port))?' · DFU':''}`].join(' · '):'';
  $('selected-port').hidden=!selected;$('selected-port').textContent=selected?`Selected: ${selected}`:'';
  $('select-port').classList.toggle('primary',!nextDevice);$('select-port').classList.toggle('secondary',nextDevice);
  $('select-port').setAttribute('aria-label',verified?'Choose a new device\'s USB port':nextDevice?'Optional: Reconnect the previous device\'s application USB port to verify firmware':needed&&application?'Reconnect the application USB port to verify firmware':needed?'Select the same radio\'s USB port':$('select-port-label').textContent);
  if(selected)$('select-port').setAttribute('aria-label',$('select-port').getAttribute('aria-label')+`. Selected: ${selected}`);
  if(ready)$('reconnect-detail').textContent='To check startup, reconnect the same radio’s application USB port after it leaves DFU/ROM.';
  if(needed){
    const nrf=state.recovery||state.pkg?.architecture==='nrf52'||$('transport-mode').value==='nrf52';
    $('reconnect-detail').textContent=application?'The transfer finished, but startup is not verified yet. Click below and choose the same radio’s application USB port — not DFU/ROM. Verification starts automatically; it does not flash or reset the radio. The browser requires a fresh click if that interface needs permission.':nrf?'The radio restarted into DFU mode. Click below and select the same radio’s DFU USB port to continue.':'Click below and select the same radio’s returning USB bootloader port to continue. Keep USB and power connected.';
    if(nrfPrepareNeedsPort)$('reconnect-detail').textContent=(state.nrfPrepareResume.reviewAfterReconnect
      ?'Keep USB plugged in. Select the same radio\'s DFU port to open the final review.'
      :'Keep USB plugged in. Select the same radio\'s DFU USB port; then choose Review & flash. Your backup decision is retained.')+
      ' The USB name and product ID can change in DFU.';
    $('select-port').setAttribute('aria-describedby','reconnect-detail');
  }else{
    $('select-port').removeAttribute('aria-describedby');
    if(verified)$('reconnect-detail').textContent='The running application answered and passed its startup checks. No further flashing step is required.';
    if(checking)$('reconnect-detail').textContent='Reading the previously authorized application port and checking the expected node identity and firmware. No flash or reset is being sent.';
  }
  if(state.verification?.startupAdvice&&(ready||needed&&application||checking))$('reconnect-detail').textContent+=' '+state.verification.startupAdvice;
  if(verificationNeedsPort&&state.bootloaderBackup?.phase==='verify'){
    $('reconnect-detail').textContent='Choose the same radio’s application USB port. Verify startup to make its saved settings available for restore.';
  }
  if(mergedRestore&&(needed||checking)){
    $('reconnect-title').textContent=checking?'Checking firmware and restoring backup':'Reconnect to restore settings';
    $('reconnect-detail').textContent=checking?'Checking startup and the chip identity before restoring the saved settings.':'Choose the same radio\'s running application USB port. The flasher checks its chip identity before restoring the saved settings.';
    if(!checking){$('select-port-label').textContent='Reconnect to restore settings';$('select-port').setAttribute('aria-label','Reconnect the application USB port to restore settings');}
    $('new-radio-hint').textContent='You can restore later from the downloaded backup if you start another radio.';
  }
  if(state.verification?.postFlashSettingsSummary&&state.postFlashSettingsApproval&&!state.postFlashSettingsApproval.attempted&&!state.busy){
    $('reconnect-callout').hidden=false;$('reconnect-title').textContent='Reconnect to finish radio settings';$('reconnect-detail').textContent='Choose this same radio’s application USB port. The page checks startup, applies your selected radio/MediaMesh settings, and reads them back. No further flashing is needed.';
    if(!state.port||dfuIds.has(portId(state.port)))$('select-port-label').textContent='Reconnect to apply settings';
  }
  const reconnect=activationReconnect();
  if(reconnect){
    const label=reconnect.applicationPort?'USB port selected for verification':'Reconnect to verify';
    $('select-port-label').textContent=label;$('select-port').setAttribute('aria-label',label);
    $('select-port').disabled=!!(reconnect.request||reconnect.applicationPort);
  }
  syncFlashReconnect();
}
function canPrepareSelectedFirmware(){
  const selected=$('artifact').value,hasImage=!!state.pkg||!!(selected&&state.items[Number(selected)]);
  return !completedFirmwareSelection()&&hasImage&&!!(state.port||state.pkg?.architecture==='uf2')&&!state.verification&&!state.plan?.written&&!state.migrationApproval&&!state.nrfPrepareResume&&!state.backupApplicationRequest&&state.recovery?.phase!=='reselect-dfu';
}
function completedFirmwareSelection(){
  const finished=state.finishedFirmware;
  return finished&&(!state.pkg||finished.sha256===state.pkg.sha256)?finished:null;
}
function assertFirmwareNotCompleted(){
  if(state.plan?.written)fail('Firmware has already been transferred. Finish the pending reset before starting another update.');
  const finished=completedFirmwareSelection();
  if(finished)fail((finished.verified?'Application startup is already verified.':'This firmware has already been transferred; activation may still need verification.')+' Choose a new device or explicitly select a firmware build before preparing another write. No reset or write was sent.');
}
function canStartNewRadio(){
  if(state.bootloaderBackup?.phase==='verify')return false;
  return !!state.verification&&!state.flashProgress&&!state.autoVerificationRunning&&!state.migrationApproval&&!state.migration&&!state.recovery&&!state.espRecovery&&!state.esp&&!state.plan?.written;
}
async function startNewRadio(){
  // This is a browser-only dismissal, not a hardware operation. In particular,
  // cancellation/errors must not resume verification or revoke a newer recovery.
  if(state.busy||!canStartNewRadio())return;
  state.busy=true;controls();
  try{
  const expected=state.verification,expectedJson=JSON.stringify(expected),port=state.port,generation=state.generation,pkg=state.pkg,plan=state.plan,installMode=state.installMode;
  const recoveryKeys=['meshfirmware.pendingMigration','meshfirmware.nrfRecovery','meshfirmware.espRecovery'],savedRecovery=recoveryKeys.map(key=>localStorage.getItem(key));
  if(savedRecovery.some(Boolean))fail('A saved write recovery or migration is pending. Reload and review it before starting a new radio.');
  const reminder=pendingMergedCompanionRestore(expected)?'This ends automatic verification and restore. Keep the downloaded backup to restore settings on the previous radio later.':'The previous firmware transfer remains startup-unverified. Only its browser verification reminder and current selections are cleared. No radio is reset, erased or written; downloaded backups and recovery records are kept.';
  if(!await confirm('Flash a new device?',expected.name||expected.model||'Previous radio',reminder,'START NEW RADIO'))return;
  if(state.verification!==expected||JSON.stringify(state.verification)!==expectedJson||state.port!==port||state.generation!==generation||state.pkg!==pkg||state.plan!==plan||state.installMode!==installMode||!canStartNewRadio()||recoveryKeys.some((key,index)=>localStorage.getItem(key)!==savedRecovery[index]))fail('The previous radio’s verification or recovery state changed. No reminder was cleared.');
  const key='meshfirmware.verifyApplication',saved=localStorage.getItem(key);
  if(saved){let record;try{record=JSON.parse(saved);}catch{fail('The saved verification reminder changed. Reload and review it before starting a new radio.');}if(JSON.stringify(record)!==JSON.stringify(expected))fail('Another page changed the saved verification reminder. Reload and review it before starting a new radio.');}
  // Remove only this reminder before unlocking the UI. A storage failure must
  // leave the current workflow intact, and must never clear recovery records.
  localStorage.removeItem(key);if(localStorage.getItem(key))fail('The previous verification reminder could not be cleared. The current workflow was retained.');
  const provider=state.manualSelections.provider;
  $('esp-write-slot').value='auto';
  state.mergedPreserve=null;state.mergedCompanionRestore=null;
  state.bluetooth?.link.close();state.bluetooth=null;$('bluetooth-status').textContent='';
  state.radioFailure=null;state.dfuSummary=null;
  clearBootloaderInfoEvidence();state.applicationProbeFailed=false;
  state.verification=null;state.port=null;state.handoff=false;state.device=null;state.detectedHardware=null;state.boardDetected=false;state.connection=null;state.connectionTrial=null;state.espChipFilter=null;
  state.nrfPrepareResume=null;
  state.knownApplicationPort=null;state.autoVerifyAttempt=null;state.backupApplicationRequest=null;state.backup=null;state.backupApproved=null;state.recoveryManual=false;state.recoveryDetectionRequested=false;state.manualSelections=provider?{provider}:{};
  clearBackupJson();invalidateFirmwareSelection();state.installMode='update';installModeSource=null;$('transport-mode').value='auto';$('already-bootloader').checked=false;$('skip-backup').checked=false;$('show-all-nrf').checked=false;$('show-all-esp').checked=false;
  for(const id of ['expected-sha','expert-offset','firmware-file','custom-url'])$(id).value='';
  $('device-name').textContent='No USB port selected';$('device-meta').textContent='Choose the next radio’s USB port. Board and role are detected after connecting.';$('port-status').textContent='Not connected';
  $('backup-summary').textContent='';$('board-detection').textContent='Choose a USB port to detect the next radio.';$('recovery-profile').value='';$('installed-identity').value='';$('recovery-detection').textContent='';
  resetAutomaticBoardSelection('Ready for a new radio. Choose USB port to detect it; the previous image and identity are no longer selected.');
  applyWadameshInstallDefault();
  $('connection-summary').textContent='Connection method is selected automatically after the running node is identified.';
  progress(0,'Ready for a new radio. Choose USB port to begin.');
  log('Previous radio startup verification was skipped by request; its transfer is not being claimed as startup-verified.');
  notice('Ready for a new radio. Click Choose USB port. Nothing was sent to either radio.');
  }catch(error){notice(error.message||String(error),true);log(`Stopped: ${error.message||error}`);}
  finally{state.busy=false;controls();}
}
function setNextAction(element=null,{scroll=true}={}){
  if(state.nextActionElement){state.nextActionElement.classList.toggle('next-action',false);state.nextActionElement.removeAttribute('aria-current');}
  state.nextActionElement=element&&!element.disabled&&!element.hidden?element:null;
  if(state.nextActionElement){state.nextActionElement.classList.toggle('next-action',true);state.nextActionElement.setAttribute('aria-current','step');}
  // Console operations update the cue without pulling readers away from output.
  // Keep the bootloader version and any USB requirement in view above the action.
  const showTarget=['update-firmware','dismiss-wireless'].includes(state.nextActionElement?.id)&&loadedBluetoothBootloader();
  nextStepScroller.update(showTarget?$('wireless-update'):state.nextActionElement,{initial:!nextStepScrolling||!scroll});
}
function nextFlasherControl(){
  if(state.busy)return state.earlyUsbBackup?.reading&&!$('flash').disabled?'flash':null;
  if(state.nrfDfuHelpVisible&&!$('nrf-dfu-help').hidden)return null;
  if(state.backupApplicationRequest)return canQuitDfuForBackup()?'quit-backup-dfu':'select-backup-application';
  if(state.nrfPrepareResume&&(!state.port||!dfuIds.has(portId(state.port))))return 'select-port';
  if(state.migrationApproval)return !state.port&&['waiting-rom','waiting-application'].includes(state.migrationApproval.phase)?'select-port':null;
  if(state.plan?.written)return state.esp?'finish':null;
  if(state.radioDefaults?.dirty)return 'radio-defaults-apply';
  if(canRestoreBootloaderBackup())return 'restore-bootloader-backup';
  if(pendingMergedCompanionRestore())return state.port?'verify-app':'select-port';
  if(state.verification?.postFlashSettingsSummary&&state.postFlashSettingsApproval&&!state.postFlashSettingsApproval.attempted)return !state.port||dfuIds.has(portId(state.port))||$('already-bootloader').checked?'select-port':'verify-app';
  if(canStartNewRadio())return 'start-new-radio';
  if(state.verification)return !state.port||dfuIds.has(portId(state.port))||$('already-bootloader').checked?'select-port':'verify-app';
  if($('advanced-options').open&&$('custom-bootloader-options').open&&
      $('custom-bootloader-file').files?.length&&!$('custom-bootloader-update').disabled)return 'custom-bootloader-update';
  if(!$('wireless-update').hidden){
    if(!state.port&&bluetoothDfuHandoff())return state.wirelessDfuRequested?'update-firmware':'wireless-dfu-step';
    if(!$('wireless-restore').hidden&&$('wireless-restore').open&&!$('apply-wireless-restore').disabled)return 'apply-wireless-restore';
    if((['unconfirmed','unverified'].includes(state.wirelessDraft?.phase)||state.wirelessDraft?.component==='bootloader')&&!$('reconnect-wireless').hidden)return 'reconnect-wireless';
    if(wirelessResultAvailable()&&!$('dismiss-wireless').hidden&&!state.wirelessDraft?.retrySettingsCheck&&
      !(state.wirelessDraft?.trialImageHash&&state.wirelessDraft.phase!=='verified'))return 'dismiss-wireless';
    if(!$('reconnect-wireless').hidden&&!$('reconnect-wireless').disabled)return 'reconnect-wireless';
    if(!state.port&&!$('update-firmware').hidden)return $('update-firmware').disabled?'dismiss-wireless':'update-firmware';
  }
  if(state.finishedFirmware?.verified&&(!state.pkg||state.finishedFirmware.sha256===state.pkg.sha256)&&!continuingDeviceFlow()&&!state.esp)return 'select-port';
  if(missingCatalogErase()&&state.port)return !$('muzi-erase-help').hidden&&!$('muzi-erase-usb').disabled?'muzi-erase-usb':'choose-erase-file';
  if(!state.port&&state.pkg?.architecture!=='uf2'){
    if(state.bluetooth?.link.connected){
      if(!$('bluetooth-hardware').hidden)return 'bluetooth-hardware';
      if(!$('hardware').value)return 'hardware';
      if(state.archive&&!state.pkg)return $('archive-entry').value?'load-entry':'archive-entry';
      if(!state.pkg&&$('provider').value==='Custom')return 'firmware-file';
      if(!state.pkg&&!$('artifact').value)return 'artifact';
    }else{
      if(bluetoothFirst()&&!$('connect-bluetooth').disabled)return 'connect-bluetooth';
      if(appleMobile&&!$('open-bluefy').hidden)return 'open-bluefy';
      if(androidMobile&&!$('open-chrome').hidden)return 'open-chrome';
    }
    return 'select-port';
  }
  if(state.recovery?.phase==='reselect-dfu')return 'select-port';
  if(state.port&&state.nrfDfuPortRequired===state.port&&
    !(canRestartNrfApplication()&&(state.applicationProbeFailed||directFlashSelected()))&&
    !(state.installMode==='update'&&!directFlashSelected()&&matchingBluetoothBackup()))return 'select-port';
  if(isBootloaderInfo()&&!dfuIds.has(portId(state.port))&&!$('already-bootloader').checked)return 'select-port';
  if(state.migration?.uart&&!state.migration.settled&&!['writing','written'].includes(state.migration.phase))return 'wait-migration';
  if(state.archive&&!state.pkg)return $('archive-entry').value?'load-entry':'archive-entry';
  if($('provider').value==='Custom'&&!state.pkg)return 'firmware-file';
  if(!state.pkg&&!$('artifact').value){
    if(!state.items.length)return null;
    for(const id of ['hardware','role'])if(!$(id).value&&[...$(id).options].filter(option=>option.value&&!option.disabled).length>(id==='hardware'?0:1))return id;
    return [...$('artifact').options].some(option=>option.value!==''&&!option.disabled)?'artifact':null;
  }
  if(state.finishedFirmware?.sha256===state.pkg?.sha256&&state.finishedFirmware?.kind==='temporary-recovery')return $('hardware').value&&$('bootloader-source').value?'load-bootloader':'hardware';
  if(state.finishedFirmware?.sha256===state.pkg?.sha256&&state.finishedFirmware?.kind==='erase')return 'artifact';
  if(state.plan)return 'flash';
  if(state.finishedFirmware&&state.finishedFirmware.sha256===state.pkg?.sha256)return null;
  if(state.pkg?.expert&&!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test($('expert-offset').value.trim()))return 'expert-offset';
  if(state.pkg?.architecture!=='uf2'&&$('transport-mode').value==='auto'&&!state.connection?.mode&&!canTryConnectionFallback()&&!selectedNrfFirmware())return 'transport-mode';
  return 'flash';
}
function updateNextAction(options){
  if(state.flashProgress){setNextAction(null);return;}
  if(state.nextDialogAction){setNextAction(state.nextDialogAction);return;}
  if(state.flashResult&&$('flash-progress-dialog').open){
    const check=$('flash-progress-reconnect');
    const needsCheck=state.wirelessDraft?.trialImageHash||state.wirelessDraft?.phase==='unconfirmed';
    setNextAction((state.flashResult.bootloader||state.flashResult.wireless&&needsCheck)&&!check.hidden?check:$('flash-progress-close'));return;
  }
  let id=nextFlasherControl();
  if(id==='flash'&&$('flash').hidden&&!$('wireless-update').hidden&&useUsbUpdateButton())id='update-firmware';
  setNextAction(id?$(id):null,options);
  if(!state.nextActionElement)return;
  if(['hardware','role','artifact'].includes(id))$('firmware-choices').open=true;
  if(['finish','wait-migration'].includes(id))revealPanel('verification-options');
  if(id==='transport-mode')revealPanel('connection-options');
  if(id==='select-port'&&state.port&&state.nrfDfuPortRequired===state.port)$('step-guidance').textContent=nrfSoftwareDfuAdvice()||nrfDfuPortGuidance();
  if(id==='choose-erase-file'||id==='muzi-erase-usb') {
    $('firmware-choices').open=true;
    $('step-guidance').textContent='Choose a recovery option under Installation before preparing an erase.';
  }
  if(id==='radio-defaults-apply'){$('radio-defaults').open=true;$('step-guidance').textContent='Apply the edited radio defaults, then continue with backup or flashing.';}
  if(id==='load-bootloader')revealPanel('bootloader-options');
  if(id==='load-entry'||id==='archive-entry')revealPanel('archive-picker');
  const messages={hardware:'Choose the exact hardware for this radio.',role:'Choose the firmware role.',artifact:'Choose a firmware build to continue.','firmware-file':'Choose a custom firmware file or load its URL.',finish:'Reset the radio to start the firmware. Keep USB and power connected.','verify-app':'Verify startup on the same radio.','wait-migration':'Wait for UART migration to finish. Do not reset an active bridge.','load-entry':'Load the archive entry for the exact board.','archive-entry':'Choose the exact board image from this release ZIP.','expert-offset':'Enter the documented flash offset for this component.','transport-mode':'Choose the bootloader connection method for this radio.'};
  if(id==='firmware-file')revealPanel('custom-firmware');
  if(id==='select-backup-application')$('step-guidance').textContent='Restart the radio, then choose its application USB port to back up. No firmware is written by this step.';
  if(id==='quit-backup-dfu')$('step-guidance').textContent='Quit DFU to start the existing application and take a fresh backup. No firmware is written by this step.';
  if(messages[id])$('step-guidance').textContent=messages[id];
  if(id==='select-port'&&isBootloaderInfo()&&!state.verification)$('step-guidance').textContent='Next: select this same radio’s DFU serial port. INFO_UF2.TXT does not prove the current port is in DFU. For an unlisted bootloader, explicitly check Already in ROM/DFU.';
  if(id==='select-port'&&state.finishedFirmware?.verified&&!state.verification)$('step-guidance').textContent='Firmware startup verified. Next: Flash a new device — choose its USB port.';
  if(state.finishedFirmware?.kind==='temporary-recovery'&&state.finishedFirmware.sha256===state.pkg?.sha256&&['load-bootloader','hardware'].includes(id))$('step-guidance').textContent='Next: choose the actual physical board and load its NORMAL bootloader. Do not flash the temporary recovery bridge again.';
  if(state.finishedFirmware?.kind==='erase'&&id==='artifact')$('step-guidance').textContent='Next: select the intended final application build. Do not repeat the erase utility.';
  if(id==='select-port'&&state.verification)$('step-guidance').textContent='Choose the same radio\'s application USB port to check startup.';
}
function controls() {
  $('wadamesh-info').hidden=!wadameshSelected();
  if(state.applicationDetection&&(state.applicationDetection.port!==state.port||state.applicationDetection.generation!==state.generation))clearApplicationDetection();
  discardStaleBootloaderInfo();
  const scope=catalogScopeKey();
  if(state.catalogScope!==scope){state.catalogScope=scope;filterCatalog('project',{preserveArtifact:true});return;}
  const candidates=catalogCandidates(),architecture=catalogArchitecture(),nrf=architecture==='nrf52',esp=architecture==='esp32',chip=currentEspChipInfo();
  const narrowedPager=esp&&candidates.source.startsWith('pager-')&&!$('show-all-esp').checked;
  const needsPagerVariant=narrowedPager&&candidates.source==='pager-model';
  $('show-all-nrf-option').hidden=!nrf||!candidates.candidates.length;
  $('show-all-esp-option').hidden=!esp||(!candidates.excluded?.length&&!candidates.source.startsWith('pager-'));
  $('inspect-esp-chip').hidden=!canInspectEspChip()||!!chip||narrowedPager;
  $('hardware-filter-status').hidden=!nrf&&!esp;
  $('hardware-filter-status').textContent=needsPagerVariant?(isRunningWadameshTak(state.device)?'Check Settings → Device on the pager for its radio chip, then select SX1262 or LR1121.':'Confirm the pager’s radio chip before choosing SX1262 or LR1121.'):narrowedPager?(candidates.candidates.length?'Showing builds for the reported radio chip.':'No catalog build matches the reported radio chip.'):nrf?$('show-all-nrf').checked?'Showing all nRF52 boards. Confirm the physical hardware before flashing.':candidates.candidates.length?candidates.source==='identified-hardware'?'Showing the previously identified nRF52 hardware.':`Showing ${candidates.candidates.length} matching nRF52 board candidates. The USB bootloader identity may be shared; choose the physical board.`:'Showing nRF52 boards only. The exact hardware has not been identified.':esp?($('show-all-esp').checked?'Showing all ESP32 boards; chip compatibility checks still apply. ':candidates.source==='rom-chip'?`Showing ${candidates.candidates.length} possible ${candidates.chipFamily} boards. `:'Showing ESP32-family boards from the USB/application hint. Exact chip and board are not identified. ')+(chip?.flashBytes?`${size(chip.flashBytes)} physical flash. `:'')+(candidates.source==='rom-chip'?'Boards with unknown chip metadata remain available. Flash size, PSRAM and screen resolution are not used to guess the model.':'Read the ESP32 chip to narrow further; this briefly restarts the radio.') :'';
  document.querySelectorAll('[data-lock]').forEach(el => { el.disabled = state.busy; });
  syncRadioCheck();
  readerBooks?.controls();
  petTracking?.controls();
  $('show-all-nrf').disabled ||= continuingDeviceFlow()||!!state.plan?.written;
  $('show-all-esp').disabled ||= continuingDeviceFlow()||!!state.plan?.written;
  $('inspect-esp-chip').disabled ||= !canInspectEspChip();
  $('backup-application-help').hidden=!state.backupApplicationRequest;
  $('quit-backup-dfu').hidden=!canQuitDfuForBackup();
  syncSelectionLink();
  updateArtifactRelease();
  updateFirmwareInspection();
  const artifact=$('artifact').value,espImage=state.pkg||(artifact?state.items[Number(artifact)]:null);
  $('esp-write-slot-setting').hidden=espImage?.architecture!=='esp32'||!!(espImage.merged||espImage.expert)||state.installMode!=='update';
  const custom=$('provider').value==='Custom';$('artifact-field').hidden=custom;
  $('role').disabled ||= custom;$('version').disabled ||= custom;
  updateBootloaderInfoPanel();
  $('select-port').disabled ||= !('serial' in navigator);
  const usbDriverHelp=$('usb-driver-help');
  usbDriverHelp.hidden=!usbDriverOs||!!state.port||continuingDeviceFlow()||!!state.backupApplicationRequest;
  if(usbDriverHelp.hidden)usbDriverHelp.open=false;
  else {
    const hardware=$('hardware').value;
    for(const row of document.querySelectorAll('#usb-driver-help [data-driver-boards]')){
      row.classList.toggle('driver-match',row.getAttribute('data-driver-boards').split('|').includes(hardware));
    }
  }
  updateBluetoothControls();
  $('prepare').hidden=isMeshtasticMigration();$('skip-backup-option').hidden=isMeshtasticMigration()||backupBeforeBootloaderWrite()||wantsMergedCompanionBackup();
  $('prepare').disabled ||= !!completedFirmwareSelection() || !!state.plan?.written || directFlashSelected() || (!state.pkg&&!$('artifact').value) || (!state.port && state.pkg?.architecture !== 'uf2');
  $('prepare').disabled ||= state.pkg?.architecture==='nrf52'&&state.plan?.sha256===state.pkg.sha256&&state.plan.port===state.port&&state.plan.generation===state.generation;
  if(canQueueUsbBackupReview())$('flash').disabled=false;
  $('flash').disabled ||= !!completedFirmwareSelection() || (!state.plan&&!canPrepareSelectedFirmware()) || state.recovery?.phase==='reselect-dfu'||!!state.plan?.written;
  if(missingCatalogErase())for(const id of ['prepare','flash'])$(id).disabled=true;
  if(state.nrfPrepareResume)for(const id of ['prepare','flash'])$(id).disabled=true;
  if(state.backupApplicationRequest)for(const id of ['prepare','flash','touch'])$(id).disabled=true;
  $('skip-backup').disabled ||= isMeshtasticMigration()||!!completedFirmwareSelection()||!!state.verification||!!state.plan?.written||!!state.migrationApproval;
  $('skip-backup-warning').hidden=!$('skip-backup').checked;$('skip-backup-option').classList.toggle('enabled',$('skip-backup').checked);
  $('workflow-guidance').textContent=wadameshSelected()?'First install needs the merged image. Updates require an existing matching Wadamesh layout. No Keymind expansion or automatic post-flash settings run.':isMeshtasticMigration()?'Export settings with a Meshtastic client before flashing. Review & flash checks the selected MeshCore firmware before confirmation.':'Review & flash automatically backs up supported radios and checks the firmware before confirmation.';
  $('finish').disabled ||= !state.esp || !state.plan?.written;
  $('wait-migration').disabled ||= !state.port || !state.migration?.uart || state.migration?.settled;
  $('recover-bridge').disabled ||= !state.port || !state.pkg || !state.migration;
  $('discard-esp-recovery').disabled ||= !state.espRecovery;
  const appConfig=state.restore?.payload?.role==='app-config',appBluetooth=appConfig&&appConfigBluetoothTarget();
  $('restore').disabled ||= !state.restorePreview || restoreWorkflowBlocked() ||
    (!appBluetooth&&(!state.port||$('already-bootloader').checked||dfuIds.has(portId(state.port))));
  $('new-hardware').disabled ||= appConfig;
  $('replace-identity').disabled ||= appConfig&&!state.restorePreview?.privateIdentity;
  $('restore').disabled ||= appConfig&&!state.restorePreview?.operations.length&&!$('replace-identity').checked;
  $('restore').disabled ||= !state.restore;
  $('restore').disabled ||= state.restore?.payload?.role==='common-cli'&&!state.restorePreview?.operations?.length&&!($('replace-identity').checked&&state.restorePreview?.privateIdentity);
  for (const id of ['touch','probe','send-command','binary-mode','verify-app']) $(id).disabled ||= !state.port;
  $('backup').disabled ||= !state.port&&$('backup-role').value!=='ripple';
  $('ripple-usb').disabled ||= restoreWorkflowBlocked()||!navigator.usb;
  $('ripple-sd').disabled ||= restoreWorkflowBlocked();
  $('ripple-key').disabled ||= !state.rippleBackup;
  $('ripple-wadamesh').disabled ||= !state.rippleBackup;
  $('ripple-files').disabled ||= !state.rippleBackup?.archive.payload.files.length;
  $('wadamesh-usb').disabled ||= !state.port||restoreWorkflowBlocked()||isNonMeshCore();
  $('wadamesh-folder').disabled ||= !state.wadameshBackup||restoreWorkflowBlocked();
  $('wadamesh-settings').disabled ||= !state.wadameshBackup?.archive.payload.privateKey;
  $('wadamesh-files').disabled ||= !state.wadameshBackup?.archive.payload.wadamesh?.files.length;
  if(isNonMeshCore())for(const id of ['backup','restore','send-command','binary-mode'])$(id).disabled=true;
  $('retry-restore').hidden=!canRetryRestore();
  $('retry-restore').disabled=$('restore').disabled||$('retry-restore').hidden;
  syncImportSelection();
  updateQuickSettingsControls();
  syncRadioDefaultsControls();
  $('wadamesh-config-cross').disabled ||= $('wadamesh-config-media').value!=='custom';
  $('wadamesh-live-config').hidden=!wadameshConfigTargetCurrent(state.wadameshConfigTarget);
  syncWadameshManagedControls();
  $('verify-app').disabled ||= (!state.verification&&!canVerifyWadameshProfile())||!!state.esp||!!state.plan?.written||$('already-bootloader').checked||dfuIds.has(portId(state.port))||!!state.migration||!!state.recovery||!!state.espRecovery;
  $('verify-app').hidden=!state.verification&&!canVerifyWadameshProfile();
  $('fetch-firmware').disabled ||= !$('artifact').value;
  updateDetectedLoader();
  const board=bootloaderItem(),keyTemplate=board?.bootloaderInfo?.keyTemplate,bootloaderAllowed=showBootloaderTools(standardBootloaderItem());
  const bootloaderSource=$('bootloader-source'),bootloaderReady=bootloaderAllowed&&!!bootloaderSource.value;
  bootloaderSource.disabled ||= !bootloaderReady;
  $('load-bootloader').disabled ||= !bootloaderReady;
  for (const id of ['dfu-key-install', 'dfu-key-recover']) $(id).disabled ||= !keyTemplate || continuingDeviceFlow();
  $('dfu-key-sign').disabled ||= !bootloaderAllowed || state.pkg?.architecture !== 'nrf52' || state.pkg.kind !== 'application' || state.pkg.erase
    || state.pkg.dfuVersion !== 0.5 || continuingDeviceFlow();
  const nrfSelection=selectedNrfFirmware();
  $('erase-source').disabled ||= !nrfSelection||!$('erase-source').value;
  $('erase-file').disabled ||= !nrfSelection;
  $('load-recovery').disabled ||= !state.recoveryCatalog||!$('recovery-profile').value;
  $('retry').disabled ||= !!completedFirmwareSelection()||!state.port||!state.pkg;
  syncInstallMode();
  updateStepGuidance(updateArtifactChoiceHighlight());
  updateBootloaderOffer();
  updateCustomBootloaderControls();
  updateDualBootControls();
  // Extras stay collapsed for ordinary updates, but never conceal a required
  // recovery/migration step or a deliberately selected destructive action.
  if(state.espRecovery)revealPanel('esp-retry-options');
  if(state.migration||state.plan?.needed)revealPanel('migration-options');
  $('nrf-actions').hidden=!!state.recovery;
  if(state.recovery)$('install-mode-hint').textContent='Recovery installs the matching application without repeating the erase.';
  else if(state.pkg?.architecture==='nrf52'&&$('flash-action').value==='wipe')revealPanel('nrf-actions');
  if(state.plan?.written)revealPanel('verification-options');
  if(state.migrationApproval){
    document.querySelectorAll('[data-lock]').forEach(el=>{el.disabled=true;});
    $('select-port').disabled=state.busy||!('serial'in navigator)||!['waiting-rom','waiting-application'].includes(state.migrationApproval.phase);
  }
  $('stop-migration-auto').hidden=!state.migrationApproval;
  $('stop-migration-auto').disabled=!state.migrationApproval;
  $('stop-migration-auto').textContent=state.busy?'Stop after the current step':'Stop automatic continuation';
  updateReconnectCallout();
  const guidedUsb=useUsbUpdateButton()&&!$('wireless-update').hidden;
  if(guidedUsb)$('update-firmware').disabled=$('flash').disabled;
  $('flash').hidden=guidedUsb||(!state.port&&state.pkg?.architecture!=='uf2'&&!continuingDeviceFlow());
  const wirelessConnected=!!state.bluetooth?.link.connected;
  const picked=$('artifact').value!=='';
  $('firmware-choices-label').textContent=picked?'Change firmware':state.port||wirelessConnected?'Choose firmware':'Choose firmware manually';
  $('usb-device-display').hidden=!state.port&&!continuingDeviceFlow()&&!isBootloaderInfo();
  const firstBluetooth=bluetoothFirst()&&!state.port&&!wirelessConnected&&!continuingDeviceFlow()&&!state.wirelessDraft;
  $('connect-bluetooth').classList.toggle('primary',firstBluetooth);
  $('connect-bluetooth').classList.toggle('secondary',!firstBluetooth);
  if(firstBluetooth||guidedUsb){
    $('select-port').classList.toggle('primary',false);
    $('select-port').classList.toggle('secondary',true);
  }
  updatePostFlashAdvice();
  updateNextAction();
  syncFlashStop();
}
async function closeEsp() { const esp=state.esp;state.esp=null;state.plan=null;if(esp)await esp.close(); }
function nrfDfuFailureDetail(error){
  const message=typeof error?.message==='string'?error.message:'';
  const info=error?.nrfDfu,ackTimeout=error?.code==='NRF_DFU_ACK_TIMEOUT'||(state.pkg?.architecture==='nrf52'&&/\bDFU did not (?:acknowledge|ack) (?:the )?packet\b/i.test(message));
  const uncertain=error?.nrfDfuUncertain===true&&!!info&&Object.isFrozen(info)&&['start','activate'].includes(info.stage);
  if(!ackTimeout&&!uncertain)return null;
  const stages={start:'starting the transfer',init:'sending the firmware metadata',data:'sending firmware data',activate:'requesting activation'};
  const knownStage=Object.hasOwn(stages,info?.stage),stage=knownStage?` while ${stages[info.stage]}`:'';
  const count=Number.isSafeInteger(info?.acknowledgedBytes)&&Number.isSafeInteger(info?.totalBytes)&&info.acknowledgedBytes>=0&&info.totalBytes>0&&info.acknowledgedBytes<=info.totalBytes?` The transport acknowledged ${info.acknowledgedBytes} of ${info.totalBytes} firmware bytes; this is not flash verification.`:'';
  // START may have begun a single-bank erase and STOP may have begun applying
  // the image even when the acknowledgement was lost. Allow the full wait;
  // when stage/size is unknown, use three minutes. Waiting proves nothing.
  const needsSettling=!knownStage||info.stage==='start'||info.stage==='activate';
  const pages=Number.isSafeInteger(info?.totalBytes)&&info.totalBytes>0&&info.totalBytes<=900*1024?Math.ceil(info.totalBytes/4096)+1:null;
  const activationMs=pages===null?180000:Math.min(30000,Math.max(500,Math.ceil(pages*89.7)))+Math.ceil(pages*204.8);
  const settleSeconds=needsSettling?Math.ceil(Math.max(180000,activationMs)/1000):0;
  const pkg=state.pkg,ordinaryApp=pkg?.architecture==='nrf52'&&pkg.kind==='application'&&pkg.mode===4&&!pkg.erase&&!pkg.destructive&&!pkg.expert&&pkg.sdSize===0&&pkg.blSize===0&&pkg.appSize===pkg.payload?.length&&!/(?:with[-_]bootloader|bootloader[-_]updater|^R_)/i.test(pkg.name||'')&&!state.recovery;
  const usb=info?.stage==='start'&&state.port?portId(state.port):null;
  const portHint=usb?` Selected port: ${usb==='USB serial'?usb:'USB '+usb}.`+
    (ackTimeout&&!dfuIds.has(usb)?' After the waiting period, check which USB port appeared when the radio entered DFU. The running application can also expose a serial port.':''):'';
  const text=ackTimeout?`No expected DFU acknowledgement was received${stage}. The cause is not yet known.${count}${portHint}`:`The DFU transfer stopped${stage}.${message?' Error: '+message:''}${count}${portHint}`;
  return {text,settleSeconds,canGuideRetry:!needsSettling&&ordinaryApp};
}
$('nrf-dfu-help-dismiss').onclick=()=>{state.nrfDfuHelpVisible=false;$('nrf-dfu-help').hidden=true;controls();};
const dfuFailureStages=new Map([['start','DFU start'],['init','DFU metadata'],['data','DFU data transfer'],['activate','DFU activation']]);
async function operation(callback,{scrollNextStep=true,resumeWorkflow=true,reportStage=null}={}) {
  if (state.busy) return;
  const startingPort=state.port;
  const previousScrolling=nextStepScrolling;nextStepScrolling=previousScrolling&&scrollNextStep;
  state.busy = true; controls();
  let outcome;
  try { outcome=await callback(); }
  catch (error) {
    if(error?.code==='BACKUP_REVIEW_CANCELLED'){outcome=chooserCancelled;notice(error.message);return;}
    const nrfDfuDetail=nrfDfuFailureDetail(error);
    if(reportStage){
      const port=state.port||startingPort;
      const dfuStage=nrfDfuDetail&&dfuFailureStages.get(error.nrfDfu?.stage);
      if(port)state.radioFailure={port,stage:dfuStage||reportStage};
    }
    if(nrfDfuDetail){
      $('nrf-dfu-help-detail').textContent=nrfDfuDetail.text;state.nrfDfuHelpVisible=true;$('nrf-dfu-help').hidden=false;
      $('nrf-dfu-help-settle').hidden=!nrfDfuDetail.settleSeconds;
      $('nrf-dfu-help-settle').textContent=nrfDfuDetail.settleSeconds?`The radio may still be preparing or applying firmware. Keep power and USB connected; do not reset or unplug it. Wait at least ${nrfDfuDetail.settleSeconds} seconds from this error before assessing its state. Waiting is a minimum, not proof that it has finished.`:'';
      for(const id of ['cable','reset','retry'])$('nrf-dfu-help-'+id).hidden=!nrfDfuDetail.canGuideRetry;
      $('nrf-dfu-help-assess').hidden=nrfDfuDetail.canGuideRetry;
    }
    state.nrfPrepareResume=null;
    revokeMigrationAutomation('Automatic migration approval revoked after an error. No automatic write or reset retry is permitted.');
    let retry=null;if(error.recovery)try{retry=validateEspWriteRecovery(error.recovery);}catch{}
    if(retry){
      state.espRecovery=retry;persistEspRecovery();
      try{await closeEsp();}catch(closeError){log(`Serial close: ${closeError.message}`);}
      state.port=null;state.generation++;$('transport-mode').value='no_reset';$('already-bootloader').checked=true;$('port-status').textContent='Select same ROM radio';
      const fresh=retry.attempts>=3||(retry.merged&&!retry.eraseComplete);
      notice(`${error.message} `+(fresh?'Chunked retry cannot continue: use Discard ESP retry record, then explicitly inspect and authorize a fresh write/wipe. Any partition migration remains pending.':"Select the SAME physical radio's waiting ROM port without resetting, inspect the original image, then acknowledge a bounded chunked retry."),true);
    }else if(!state.verification&&error.code==='APPLICATION_UNIDENTIFIED'&&error.usbSerialAvailable===true&&nrfApplicationUsbIds.includes(portId(state.port))){
      const bluetooth=navigator.bluetooth?.requestDevice?' Use Connect via Bluetooth to identify or back up a Bluetooth Companion.':'';
      notice((nrfSoftwareDfuAdvice()||nrfDfuPortGuidance())+bluetooth);
    }else if(serialControlSignalError(error))notice(state.migration?'USB control failed during partition expansion. Keep power connected and use the migration recovery controls.':'USB control failed. Reconnect the cable and select the same radio again.',true);
    else notice(error.message || String(error),!error.backupApplicationRequired&&!(error.code==='APPLICATION_UNIDENTIFIED'&&error.usbSerialAvailable===true));
    if(nrfDfuDetail)$('nrf-dfu-help').scrollIntoView?.({behavior:'smooth',block:'start'});
    log(`${error.code==='APPLICATION_UNIDENTIFIED'&&error.usbSerialAvailable===true?'USB open; application unidentified':error.backupApplicationRequired?'Backup waiting':'Stopped'}: ${error.message || error}`);
    if(error.rippleRestartDetail)log('Ripple USB restart: '+error.rippleRestartDetail);
    if(state.flashResult&&!state.flashResult.failed&&$('flash-progress-dialog').open){
      state.flashResult.failed=true;$('flash-progress-dialog').classList.toggle('flash-complete',false);$('flash-progress-dialog').classList.toggle('flash-result-error',true);
      $('flash-progress-title').textContent='DONE — check required';
      $('flash-progress-stage').textContent=state.flashResult.applicationVerified?'Application startup verified, but a later step stopped.':'Firmware transfer finished, but a later step stopped.';
      $('flash-progress-warning').textContent=`A later step stopped: ${error.message||String(error)} Review the console before retrying. ${state.flashResult.applicationVerified?'Application startup was already verified.':'Transfer completion does not prove application startup.'}`;
      $('flash-progress-advice').hidden=true;
    }
  }
  finally {
    if(outcome===chooserCancelled)nextStepScrolling=false;
    state.busy=false;controls();nextStepScrolling=previousScrolling;
    if(resumeWorkflow&&outcome!==chooserCancelled){
      const pending=state.approvalResumeRequested;state.approvalResumeRequested=null;
      if(pending&&state.migrationApproval?.phase===pending.phase)void operation(()=>resumeApprovedPort(pending.port));
      else if(!requestAutomaticBackupReconnect()){
        requestAutomaticVerification();
        checkPendingDfuReturn();
      }
    }
  }
  return outcome;
}
let openingApplication=null;
function disconnectSelectedPort(){
  state.blockedDfuPort=null;
  state.profileDfuPort=null;
  // A cycling DFU port can disappear before the user can copy its report.
  // Preserve only the last completed read, never permission or boot actions.
  const snapshot=!state.flashProgress&&state.dfuSummary?.source==='USB'&&sameUsbSelection(state.dfuSummary)
    ? state.dfuSummary.text : null;
  if(state.flashProgress){
    state.flashProgress.usbDisconnected=true;
    syncDfuActivationNotice(state.flashProgress);
  }
  const readingBackup=!!state.earlyUsbBackup?.reading;
  discardEarlyUsbBackup();clearBootloaderInfoEvidence();state.applicationProbeFailed=false;state.port=null;state.generation++;state.plan=null;state.boardDetected=false;
  if(snapshot&&!state.bluetooth?.link.connected){
    state.dfuSummary={port:null,generation:state.generation,source:'USB',text:snapshot};
    void checkRadio({fileOnly:true});
  }
  if(readingBackup)progress(0,'USB disconnected during backup. Select the running radio to try again.');
  state.recoveryManual=false;state.recoveryDetectionRequested=false;$('recovery-profile').value='';$('installed-identity').value='';$('recovery-detection').textContent='';
  $('board-detection').textContent='Selected port disconnected; detect again after selecting the same radio.';
  if(!state.handoff&&!state.recovery&&!state.migration){state.device=null;state.backupApproved=null;}
  $('port-status').textContent='Disconnected';log('Selected USB port disconnected. No different port will be substituted.');controls();
}
async function openApplicationLink(link,port,generation,retryOpen=null){
  if(!retryOpen)return link.open(115200,{application:true});
  const opening={port,generation,disconnected:port.connected===false};
  openingApplication=opening;
  try {
    await link.open(115200,{application:true,retryOpen});
  } finally {
    openingApplication=null;
    if(opening.disconnected&&state.port===port&&state.generation===generation)disconnectSelectedPort();
  }
}
async function linkOperation(callback,{onOpenRetry}={}) {
  if(state.migration) fail('A partition migration is pending. Application commands and backups are blocked until its final firmware write is verified.');
  if(state.recovery) fail('Finish the pending nRF52 recovery before opening application commands.');
  if(state.espRecovery) fail('An ESP32 write retry is pending. Re-select the same ROM radio and finish or explicitly discard its retry record before application commands.');
  if (!state.port) fail('Choose a USB port first.');
  if (dfuIds.has(portId(state.port)) || $('already-bootloader').checked || currentManualNrfDfu() || currentAcknowledgedNrfDfu()) fail('Backup/application commands cannot run on a selected DFU port. Choose the running application port instead.');
  const port=state.port,generation=state.generation,assertCurrent=()=>{if(state.port!==port||state.generation!==generation)fail('Selected port changed or disconnected while opening the application. Re-select and detect again.');};
  await closeEsp();assertCurrent();const link = new SerialLink(port);
  await openApplicationLink(link,port,generation,onOpenRetry?{assertCurrent,onRetry:onOpenRetry}:null);
  try { assertCurrent();return await callback(link); } finally { await link.close(); }
}
function confirmationActionLabel(action,pkg=null,plan=null) {
  if(action==='WIPE WITHOUT BACKUP'&&pkg?.architecture==='nrf52'&&!pkg.erase&&!plan?.erasePkg){
    const components={bootloader:'Replace bootloader',softdevice:'Replace SoftDevice',softdevice_bootloader:'Replace bootloader & SoftDevice'};
    if(Object.hasOwn(components,pkg.kind))return components[pkg.kind];
  }
  const labels={
    'SAME DEVICE':'Yes, this is the same radio',
    'ERASE COMPANION':'Erase identity, contacts and settings',
    'USE NRF DFU PORT':'Use this DFU port',
    'FLASH':'Flash firmware',
    'FLASH BLUETOOTH':'Install over Bluetooth',
    'BLUETOOTH BOOTLOADER':'Back up & start DFU',
    'USE CUSTOM BOOTLOADER':'Use custom bootloader',
    'UPDATE IN PLACE':'Update in place',
    'WIPE WITHOUT BACKUP':'Erase & flash without backup',
    'CONTINUE WITHOUT BACKUP':'Continue without backup',
    'CUSTOM ERASE':'Use custom erase utility',
    'ENTER BOOTLOADER':'Enter USB bootloader',
    'BINARY MODE':'Enable binary USB mode',
    'START NEW RADIO':'Flash a new device',
    'FORCE CHIP REVISION':'Flash despite revision mismatch',
    'RETRY IN CHUNKS':'Retry write in chunks',
    'EXPAND AND FLASH':'Expand & flash firmware',
    'MERGED COMPANION BACKUP':'Erase, flash & restore',
    'MERGED COMPANION BACKUP':'Erase, install & restore settings',
    'EXPAND PARTITIONS':'Expand partitions',
    'DISCARD RETRY STATE':'Discard retry record',
    'READ ESP32 CHIP':'Restart & read chip',
    'APPLY SETTINGS':'Apply settings',
    'REMOVE CHANNEL':'Remove channel',
    'REMOVE CONTACT':'Remove contact'
  };
  if(Object.hasOwn(labels,action))return labels[action];
  if(/^WRITE 0x[0-9a-f]+$/i.test(action))return 'Write at '+action.slice(6);
  if(/^RECOVERY /.test(action))return 'Install recovery bridge';
  if(/^RESTORE /.test(action))return 'Restore settings';
  if(/^[a-z0-9_-]+-to-[a-z0-9_-]+$/i.test(action))return 'Override board mismatch';
  return 'Confirm operation';
}
function inactiveEspSlotAdvice(plan=state.plan){
  if(plan?.writesBootSlot===null)return `The boot-selected slot could not be determined. ${plan.slotSelection==='both'?'Both slots were':`Slot ${String(plan.slotSelection||'').toUpperCase()} was`} written, but the running application and startup are unverified. No post-flash settings will be sent.`;
  if(plan?.writesBootSlot!==false)return '';
  return `Only slot ${String(plan.slotSelection||'').toUpperCase()} was written. OTA boot selection was not changed; the other slot remains selected for boot. The newly written firmware's startup is not verified, and no post-flash settings are sent to the old application.`;
}
function flashSlotControls(pkg,plan,settingsPlan,requested=$('esp-write-slot').value||'auto'){
  if(pkg?.architecture!=='esp32'||pkg.merged||plan?.merged)return null;
  const choices=espSlotChoices(pkg,plan),fixed=!!(state.migrationApproval||state.migration||state.espRecovery||plan.needed||plan.verified||plan.chunkedRecovery);
  const bootChoice=choices.options.find(option=>option.value!=='both'&&option.addresses.includes(choices.bootAddress));
  const canSelect=choices.canSelect&&!fixed;
  const preferred=canSelect?(bootChoice?.value||'a'):choices.selected;
  return {...choices,canSelect,selection:requested==='auto'||plan.chunkedRecovery?preferred:requested,
    options:choices.options.map(option=>({...option,available:option.available&&!(settingsPlan&&option.writesBootSlot!==true)}))};
}
function confirm(title, detail, warning, action, {detailLines=false,primaryAction=false}={}) {
  const port=state.port,generation=state.generation,pkg=state.pkg,plan=state.plan,installMode=state.installMode;
  $('confirm-title').textContent = title; $('confirm-detail').textContent = detail; $('confirm-detail').classList.toggle('confirm-detail-lines',detailLines); $('confirm-warning').textContent = warning;
  $('confirm-submit').textContent=confirmationActionLabel(action,pkg,plan);$('confirm-submit').disabled=false;
  const primary=action==='SAME DEVICE'||primaryAction;
  $('confirm-submit').classList.toggle('primary',primary);$('confirm-submit').classList.toggle('danger',!primary);
  const dialog = $('confirm-dialog'); dialog.returnValue = ''; dialog.showModal();
  state.nextDialogAction=$('confirm-submit');updateNextAction();
  return new Promise(resolve => dialog.addEventListener('close',() => {const accepted=dialog.returnValue==='confirm'&&state.port===port&&state.generation===generation&&state.pkg===pkg&&state.plan===plan&&state.installMode===installMode&&(action!=='SAME DEVICE'||!!port);state.nextDialogAction=null;updateNextAction();resolve(accepted);},{once:true}));
}
function download(name, bytes, type = 'application/octet-stream') {
  const url=URL.createObjectURL(new Blob([bytes],{type})),link=document.createElement('a');
  link.href=url;link.download=name;link.hidden=true;
  document.body.append(link);
  try{link.click();}
  finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
}
function choose(title,detail,buttons,{backupJson=null,backupDetails=''}={}) {
  $('question-title').textContent=title;$('question-detail').textContent=backupJson?'':detail;$('question-detail').hidden=!!backupJson;
  $('question-backup-title').hidden=!backupJson;$('question-title').hidden=!!backupJson;
  state.backupTextGeneration++;
  $('question-backup-json-view').hidden=!backupJson;$('question-backup-json').value=backupJson||'';$('question-backup-json-status').textContent='';
  $('question-backup-summary').textContent=backupJson?backupDetails:'';$('question-backup-summary').hidden=!backupJson||!backupDetails;
  const coverage=$('question-backup-coverage');
  coverage.hidden=!!backupJson||!backupDetails;
  coverage.textContent=coverage.hidden?'':backupDetails;
  const primary=buttons.some(([id])=>id==='save')?'save':'continue';
  const form=$('question-actions'),actions=buttons.map(([value,label,onClick])=>{const button=document.createElement('button');button.value=value;button.textContent=label;button.className=value===primary?'primary':'secondary';if(onClick)button.onclick=onClick;return button;});form.replaceChildren(...actions);
  const dialog=$('question-dialog');dialog.returnValue='cancel';dialog.showModal();state.nextDialogAction=['save','continue','skip','later','prepare'].map(value=>actions.find(button=>button.value===value)).find(Boolean)||null;updateNextAction();return new Promise(resolve=>dialog.addEventListener('close',()=>{state.nextDialogAction=null;state.backupTextGeneration++;$('question-backup-json').value='';$('question-backup-json-view').hidden=true;$('question-backup-summary').textContent='';$('question-backup-summary').hidden=true;$('question-backup-title').hidden=true;$('question-title').hidden=false;coverage.hidden=true;coverage.textContent='';updateNextAction();resolve(dialog.returnValue);},{once:true}));
}
function persistFlow(field,key) { if(state[field])localStorage.setItem(key,JSON.stringify(state[field]));else localStorage.removeItem(key); }
function persistEspRecovery(){try{persistFlow('espRecovery','meshfirmware.espRecovery');}catch{log(state.espRecovery?'ESP retry state could not be saved in browser storage. It remains in memory only; keep this page open until recovery finishes.':'The old ESP retry record could not be removed from browser storage and may reappear after reload. Keep this page open and review any stale retry record before another operation.');}}
function invalidateApplicationEvidence(){clearBackupJson();state.nrfPrepareResume=null;state.backupApproved=null;state.backup=null;state.device=null;state.boardDetected=false;state.handoff=false;state.knownApplicationPort=null;state.autoVerifyAttempt=null;$('skip-backup').checked=false;}
function clearVerification(){state.nrfReturn=null;state.verification=null;state.espStartup=null;persistFlow('verification','meshfirmware.verifyApplication');}
function isMeshtastic(device=state.device){return device?.firmwareFamily==='meshtastic'||device?.role==='meshtastic';}
function isBootloaderInfo(device=state.device){return device?.firmwareFamily==='bootloader'||device?.role==='bootloader';}
function isNonMeshCore(device=state.device){return isMeshtastic(device)||isBootloaderInfo(device);}
// This recovery marker preserves only the streamlined UI after a reload. It
// never proves board identity or authorizes an erase, write or reconnect.
function isMeshtasticMigration(){return isMeshtastic()||state.recovery?.sourceFirmware==='meshtastic';}
function directFlashSelected(){return isMeshtasticMigration()||$('skip-backup').checked;}
const meshtasticMigrationWarning='Meshtastic is running. Installing MeshCore replaces it; Meshtastic settings, channels and identity are not converted into a MeshCore backup. Export any Meshtastic settings separately before continuing.';
const bootloaderInfoWarning='INFO_UF2.TXT is a file-based board hint, not proof of the selected USB device or its current mode. Select the same physical radio’s DFU serial port before flashing. No file is copied to the drive.';
function clearBootloaderInfoEvidence({keepLayout=false}={}){if(!keepLayout)state.nrfSoftDeviceInfo=null;state.bootloaderInfo=null;if(isBootloaderInfo()){state.device=null;state.detectedHardware=null;state.boardDetected=false;state.backupApproved=null;state.knownApplicationPort=null;}}
function discardStaleBootloaderInfo(){
  // The advisory layout stays valid when the firmware selection changes, but
  // must never carry into another USB connection or authorize a board override.
  if(state.nrfSoftDeviceInfo&&state.nrfSoftDeviceInfo.port!==state.port)state.nrfSoftDeviceInfo=null;
  if(state.bootloaderInfo&&(state.bootloaderInfo.port!==state.port||state.bootloaderInfo.generation!==state.generation))clearBootloaderInfoEvidence({keepLayout:true});
}
function preparedNrfLayoutCheck(){const plan=state.plan;return !!state.port&&state.pkg?.architecture==='nrf52'&&state.pkg.kind==='application'&&plan?.port===state.port&&plan.generation===state.generation&&plan.sha256===state.pkg.sha256;}
function selectedNrfSoftDevice(){return state.nrfSoftDeviceInfo?.port===state.port?state.nrfSoftDeviceInfo?.softDevice:null;}
function bootloaderInfoAvailable(){
  // A UART bridge is not a UF2 drive. Silence from a BLE-only application
  // must not offer an unrelated file-based nRF52 identification path.
  if(!state.port||chooseConnection({usbInfo:state.port.getInfo()||{}}).source==='uart-usb')return false;
  return !state.migration&&!state.migrationApproval&&!state.recovery&&!state.espRecovery&&!state.verification&&!state.handoff&&!state.esp&&!state.plan&&(state.applicationProbeFailed||dfuIds.has(portId(state.port))||isBootloaderInfo());
}
function updateBootloaderInfoPanel(){
  const layoutOnly=preparedNrfLayoutCheck(),available=layoutOnly||bootloaderInfoAvailable(),status=$('bootloader-info-status');
  $('read-bootloader-info').disabled=state.busy||!available;
  if(layoutOnly){
    const softDevice=selectedNrfSoftDevice();
    status.textContent=softDevice?`Read ${softDevice} from INFO_UF2.TXT. ${nrfSoftDeviceWarning(state.pkg,softDevice)||'This file is not proof of USB identity.'}`:'Optional: choose INFO_UF2.TXT from this radio to check the SoftDevice. No drive mounted? Serial DFU flashing can continue without it.';
    return;
  }
  const result=isBootloaderInfo()?applicationBoard():null;
  status.textContent=result?[result.hardware?`Read INFO_UF2.TXT; selected ${result.hardware}.`:result.reason,result.candidates.length>1?'Candidates: '+result.candidates.join(', ')+'.':'',bootloaderInfoWarning].filter(Boolean).join(' '):'Optional: only use this if the radio exposes a bootloader drive with INFO_UF2.TXT. No drive mounted? Choose Hardware instead. Serial DFU flashing needs no drive.';
}
function applicationBoard(device=state.device){return isBootloaderInfo(device)?detectBootloaderBoard({items:state.items,info:state.bootloaderInfo?.info,usbInfo:state.port?.getInfo()||{}}):isMeshtastic(device)?detectMeshtasticBoard({items:state.items,hwModel:device.meshtasticHardware,pioEnv:device.meshtasticPioEnv}):detectBoard({items:state.items,deviceModel:device?.model||'',radioChip:device?.radioChip,usbInfo:state.port?.getInfo()||{}});}
function currentApplicationEvidence(){return !!state.port&&state.portLabelEvidence?.port===state.port&&state.portLabelEvidence?.device===state.device&&!continuingDeviceFlow();}
function meshCoreDeviceSummary(device){
  const truncated=isRunningWadameshTak(device)&&device.version===device.shortVersion;
  const firmware=device.version?`Installed ${device.version}${truncated?'… (short USB version)':''}`:'Installed version unavailable';
  const radio=isSharedPagerModel(device.model)?(device.radioChip?`Radio chip ${device.radioChip} (reported over USB)`:'Radio chip not reported over USB'):'';
  return [device.model||device.role,firmware,radio,device.publicKey?'identity '+device.publicKey.slice(0,12):''].filter(Boolean).join(' · ');
}
function requireMeshCoreApplication(){if(isBootloaderInfo())fail('Only bootloader information has been read. Select the running MeshCore application before backup, restore or serial-console commands.');if(isMeshtastic())fail('Meshtastic is running. MeshCore backup, restore and serial commands are available after MeshCore is installed. Export Meshtastic settings separately with a Meshtastic client.');}
function bluetoothBoard(device=state.bluetooth?.device){
  if(!device)return null;
  return isMeshtastic(device)
    ? detectMeshtasticBoard({items:state.items,hwModel:device.meshtasticHardware,pioEnv:device.meshtasticPioEnv})
    : detectBoard({items:state.items,deviceModel:device.model,radioChip:device.radioChip});
}
function bluetoothNrfCompanion(device=state.bluetooth?.device){
  const board=device?.role==='companion'?bluetoothBoard(device):null;
  return board?.source==='application-model'&&board.hardware&&state.items.some(item=>item.hardware===board.hardware&&item.architecture==='nrf52')?board:null;
}
function wirelessArtifact(item){
  return {name:item.name,hardware:item.hardware,version:item.version,provider:item.provider,role:item.role,
    architecture:item.architecture,action:item.action,project:item.project,url:item.url,...(item.local?{local:true}:{})};
}
function wirelessDraftMatches(method,item){
  const draft=state.wirelessDraft;
  if(!item||draft?.method!==method||draft.component==='bootloader')return false;
  if(draft.bluetoothTarget){
    const target=secureBleTarget(item.bootloaderInfo);
    if(!target||['hardwareVersion','fwid','base','deviceName'].some(key=>target[key]!==draft.bluetoothTarget[key]))return false;
  }
  return Object.entries(draft.item).every(([field,value])=>item[field]===value)
    &&(!item.sha256||item.sha256===draft.sha256);
}
function wirelessPreparedBytes(method,item,device){
  const draft=state.wirelessDraft;
  return wirelessDraftMatches(method,item)&&(!device||!draft.publicKey||device.publicKey===draft.publicKey)
    ?state.wirelessImage:null;
}
async function rememberWirelessUpdate(draft,bytes,archive){
  const previous=state.wirelessDraft;
  if(!sameWirelessTarget(previous,draft)){
    state.wirelessImage=null;
    state.wirelessVerifyMessage=null;
    state.wirelessBackupProof=null;
    state.wirelessBackupArchive=null;
    state.wirelessRestoreTarget=null;
  }
  // Keep the comparison data in this tab's memory along with the backup.
  if(archive&&archive.payload?.publicKey===draft.publicKey){
    state.wirelessBackupProof=companionBackupProof(archive);
    state.wirelessBackupArchive=archive;
  }
  state.wirelessDraft=draft;
  if(bytes)state.wirelessImage=bytes;
  return savePreparedWirelessUpdate(draft,bytes);
}
function wirelessDraftFor(method,item,device,phase,sha256){
  return {method,item:wirelessArtifact(item),phase,sha256,publicKey:device?.publicKey||null,installed:device?.version||null,
    model:device?.model||null,...(method==='bluetooth'?{bluetoothTarget:secureBleTarget(item.bootloaderInfo)}:{})};
}
function wirelessResultAvailable(){
  return ['transferred','unconfirmed','unverified','verified','relayed'].includes(state.wirelessDraft?.phase)||!!currentWifiCompanionUpdate()?.relayed;
}
function canVerifyWireless(){
  const wifi=currentWifiCompanionUpdate();
  return wirelessResultAvailable()||!!(wifi?.url&&wifi.downloadRequested);
}
const wirelessRestoreSections={channels:'Channels',contacts:'Contacts',settings:'Node & radio settings'};
function wirelessBackupArchive(draft,device){
  const archive=state.wirelessBackupArchive||state.restore;
  return archive?.payload?.role==='companion'&&archive.payload.publicKey===(draft.publicKey||device.publicKey)?archive:null;
}
function wirelessRestoreContext(){
  const draft=state.wirelessDraft,target=state.wirelessRestoreTarget,session=state.bluetooth;
  if(!draft||!target||target.sha256!==draft.sha256||target.session!==session||!session?.link.connected)return null;
  const archive=wirelessBackupArchive(draft,target.device);
  if(!archive)return null;
  const canReplace=!!archive.payload.privateKey&&archive.payload.publicKey!==target.device.publicKey;
  return {draft,target,session,archive,canReplace};
}
function syncWirelessRestore(){
  const context=wirelessRestoreContext();
  $('wireless-restore').hidden=!context;
  $('wireless-selective-import').disabled=state.busy||!context||!!state.port||restoreWorkflowBlocked();
  $('wireless-restore-identity-label').hidden=!context?.canReplace;
  if(!context?.canReplace)$('wireless-restore-identity').checked=false;
  $('apply-wireless-restore').disabled=state.busy||!context||
    (!Object.keys(wirelessRestoreSections).some(section=>$('wireless-restore-'+section).checked)&&!$('wireless-restore-identity').checked);
}
function bluetoothDfuInstruction({profile,deviceName}){
  return profile==='t1000_e'
    ?`Use start ota secure on updated trackers. On OTAFIX 2.4.20 or earlier, unplug the charging cable and turn the tracker off, then hold its button for three seconds. Choose ${deviceName}.`
    :`Use start ota secure on updated radios or enter Secure DFU manually, then select ${deviceName}.`;
}
function bluetoothDfuHandoff(item=selectedSecureBleItem()){
  if(!navigator.bluetooth?.requestDevice||state.wirelessDraft?.phase!=='handoff'||!wirelessDraftMatches('bluetooth',item))return null;
  return item.local&&!state.wirelessImage?null:item.bootloaderInfo;
}
function bluetoothFirst(){
  return !!navigator.bluetooth?.requestDevice&&(appleMobile||androidMobile||!navigator.serial?.requestPort);
}
function updateWirelessControls(){
  const panel=$('wireless-update'),button=$('update-firmware'),draft=state.wirelessDraft,wifi=currentWifiCompanionUpdate();
  const wifiItem=selectedWifiCompanionItem(),bleItem=selectedSecureBleItem();
  const loaded=loadedBluetoothBootloader();
  const canUseBluetooth=!!navigator.bluetooth?.requestDevice;
  const blocked=continuingDeviceFlow()||restoreWorkflowBlocked()||!!state.backupApplicationRequest||state.installMode!=='update';
  const usb=useUsbUpdateButton();
  const bluetooth=state.bluetooth?.link.connected?state.bluetooth:null;
  const readyOverBluetooth=canUseBluetooth&&bluetooth?.device.role==='companion'&&!!bleItem;
  panel.hidden=blocked||!(usb||draft||wifi||loaded||(!state.port&&(readyOverBluetooth||wifiCompanionReady(wifiItem))));
  const target=usb?state.items[Number($('artifact').value)]:(wifi?.item||draft?.item||bleItem||wifiItem);
  const device=usb?state.device:bluetooth?.device||state.device;
  const installed=usb?device?.version:draft?.installed||device?.version;
  const version=target?.version&&target.hardware?`${target.hardware} · ${installed||'Installed version unavailable'} → ${target.version}${usb?' · USB':''}`:'';
  const loader=draft?.component==='bootloader';
  const firmwareLabel=loader?target.hardware+' · OTAFIX '+installed+' → '+target.version:target?.local?`${target.hardware} / ${target.name}`:version;
  const summarizesBluetooth=!panel.hidden&&!usb&&bluetooth?.device.role==='companion'&&!(draft?.phase==='handoff'&&draft.interrupted)&&
    (!!loaded?.board||!!version&&installed===device.version&&
      (!draft?.publicKey||draft.publicKey===device.publicKey)&&target.hardware===bluetoothBoard(device)?.hardware);
  if(bluetooth)renderBluetoothStatus(bluetooth,summarizesBluetooth);
  $('bluetooth-radio').hidden=!$('bluetooth-status').textContent;
  const bootloader=panel.hidden||usb?null:bluetoothDfuHandoff(bleItem);
  const manualRestart=!!bootloader&&!state.wirelessDfuRequested;
  $('wireless-dfu-step').hidden=!manualRestart;
  const title=manualRestart?'Restart the radio into Bluetooth DFU':'';
  const instructions=manualRestart?bluetoothDfuInstruction(bootloader):'';
  if($('wireless-dfu-title').textContent!==title)$('wireless-dfu-title').textContent=title;
  if($('wireless-dfu-instructions').textContent!==instructions)$('wireless-dfu-instructions').textContent=instructions;
  const result=wirelessResultAvailable(),verified=draft?.phase==='verified';
  const resume=canResumeBluetooth(bleItem);
  const handoffUnavailable=!usb&&!state.busy&&draft?.method==='bluetooth'&&draft.phase==='handoff'&&!bootloader;
  button.hidden=handoffUnavailable||(result&&!resume);
  button.disabled=state.busy||!!loaded&&!loaded.secure;
  button.textContent=loaded?'Update bootloader':resume?'Resume with '+bleItem.bootloaderInfo.deviceName:wifi?.url?'Continue Wi-Fi update':bootloader?`Select ${bootloader.deviceName}`:'Update firmware';
  const downgrade=target?.version?firmwareVersionWarning(installed,target.version):'';
  const instruction=handoffUnavailable
    ?'The original build or board profile is unavailable. Discard this prepared update to choose a file again.'
    :loader?(state.wirelessVerifyMessage||'Keep power connected. Reconnect when the radio restarts.'):verified?(state.wirelessVerifyMessage||[`Installed version verified: ${draft.reportedVersion}.`,draft.settingsCheck].filter(Boolean).join(' '))
    :draft?.phase==='unverified'?(state.wirelessVerifyMessage||'The last check did not confirm the expected firmware.')
    :draft?.phase==='unconfirmed'&&!draft.trialImageHash?(state.wirelessVerifyMessage||'Final reply missing. Check the installed version first. Resume only if the radio is still in DFU.')
    :result?(state.wirelessVerifyMessage||(draft?.trialImageHash?'Reconnect to see which firmware started and check your settings.'
      :draft?.method==='bluetooth'&&draft.backupSaved?'Reconnect to check the installed firmware and see whether settings need restoring.'
      :draft?.phase==='transferred'?'Firmware transfer finished.':'Check the radio if you want to confirm the installed firmware.'))
    :bootloader&&!state.wirelessImage?'The original ZIP will download again and be checked before upload.'
    :wifi?.url?'Join MeshCore-OTA in Wi-Fi settings, then return here.':'';
  $('wireless-update-status').textContent=loaded?loaded.label:[firmwareLabel,instruction,downgrade].filter(Boolean).join(' ');
  $('reconnect-wireless').hidden=!canVerifyWireless()||(verified&&!draft.retrySettingsCheck)||!canUseBluetooth;
  $('reconnect-wireless').textContent=loader?'Reconnect & verify bootloader':verified?'Check settings again':draft?.method==='bluetooth'&&draft.backupSaved?'Reconnect & check settings':'Reconnect & verify';
  $('dismiss-wireless').hidden=!loaded&&!draft&&!result;
  $('dismiss-wireless').classList.toggle('primary',result);
  $('dismiss-wireless').classList.toggle('secondary',!result);
  $('dismiss-wireless').textContent=loaded?'Back to firmware':['unconfirmed','unverified'].includes(draft?.phase)?'Dismiss':result?'Done':'Discard prepared update';
  syncQuickBootloader();
  syncWirelessRestore();
  return summarizesBluetooth;
}
function updateBluetoothControls(){
  const session=state.bluetooth,connected=session?.link.connected===true,board=bluetoothBoard();
  const locked=continuingDeviceFlow()||restoreWorkflowBlocked()||!!state.backupApplicationRequest;
  const bluetoothHandoff=!state.port&&state.wirelessDraft?.method==='bluetooth'&&
    ((!!bluetoothDfuHandoff()&&!state.wirelessDraft.interrupted)||(!connected&&canVerifyWireless()));
  $('connect-bluetooth').hidden=!navigator.bluetooth?.requestDevice||bluetoothHandoff;
  $('bluetooth-dfu-modes').hidden=!navigator.bluetooth?.requestDevice||!!state.port||connected||locked;
  $('connect-bluetooth').disabled ||= locked&&!connected;
  $('connect-bluetooth').textContent=connected?'Disconnect Bluetooth':'Connect via Bluetooth';
  $('bluetooth-hardware').hidden=!board?.hardware||$('hardware').value===board.hardware||!Array.from($('hardware').options).some(option=>option.value===board.hardware);
  $('bluetooth-hardware').disabled ||= locked;
  $('backup-bluetooth').hidden=!connected||isMeshtastic(session?.device);
  $('backup-bluetooth').disabled ||= locked;
  const nrfCompanion=connected&&bluetoothNrfCompanion(),item=nrfCompanion?bluetoothUpdateItem():null;
  $('download-bluetooth-update').disabled ||= !item||!!loadedBluetoothBootloader();
  $('bluetooth-update-status').textContent=nrfCompanion
    ?(item?'Use Update over Bluetooth with a Secure DFU bootloader, or download the ZIP for the Nordic DFU app.':'Choose a Bluetooth or Full Companion build under Update.')
    :'Use Manual downloads to choose a ZIP, or connect a running nRF52 Companion to identify its bootloader.';
  const wireless = selectedSecureBleItem();
  $('secure-bluetooth-update').hidden = !navigator.bluetooth?.requestDevice || !wireless ||
    (!!state.wirelessDraft&&!bluetoothDfuHandoff(wireless)&&!canResumeBluetooth(wireless));
  $('flash-secure-bluetooth').disabled ||= !wireless;
  $('save-bluetooth-update-backup').hidden=!wireless||!session?.backup||bluetoothBoard()?.hardware!==wireless.hardware;
  $('save-bluetooth-update-backup').textContent=appleMobile&&navigator.share?'Save settings backup':'Download settings backup';
  $('view-bluetooth-update-backup').hidden=!appleMobile||$('save-bluetooth-update-backup').hidden;
  const guidedBle=!!wireless&&!state.port&&(session?.link.connected&&session.device.role==='companion'||wirelessDraftMatches('bluetooth',wireless));
  $('manual-bluetooth-dfu').hidden=guidedBle;
  $('flash-secure-bluetooth').hidden=guidedBle;
  if(wireless){
    const handoff=wirelessDraftMatches('bluetooth',wireless)&&state.wirelessDraft.phase==='handoff';
    $('flash-secure-bluetooth').textContent=handoff?'Select Bluetooth bootloader':connected?'Update over Bluetooth':'Install from Bluetooth DFU';
    $('secure-bluetooth-hint').hidden=handoff||guidedBle;
    $('secure-bluetooth-hint').textContent=handoff?'':connected&&session.device.role==='companion'
        ?(session.device.bootSlots?'Downloads a settings backup and checks whether the radio can try the update in slot B.':'Downloads a settings backup and requests Bluetooth update mode.')
        :'Use this if the radio is already in DFU. For a running radio, use the main update button to back up first.';
  }
  updateWifiCompanionControls();
  return updateWirelessControls();
}

function localBluetoothItem(pkg,hardware){
  if(!hardware||pkg.architecture!=='nrf52'||pkg.kind!=='application'||pkg.erase||pkg.destructive)return null;
  const profiles=new Map();
  for(const item of state.items){
    if(item.hardware===hardware&&item.project==='MeshCore'&&item.architecture==='nrf52'&&item.action==='flash'&&secureBleTarget(item.bootloaderInfo))
      profiles.set(item.bootloaderInfo.url,item.bootloaderInfo);
  }
  if(profiles.size!==1)return null;
  const version=nrfApplicationVersion(pkg);
  return {name:pkg.name,sha256:pkg.sha256,hardware,version:version?`v${version}`:null,
    architecture:pkg.architecture,provider:'Custom',role:'custom',action:'flash',project:'MeshCore',
    url:null,local:true,bootloaderInfo:profiles.values().next().value};
}

function bluetoothFirmwareSelection(){
  const index=$('artifact').value;
  return state.localFirmware ? state.localFirmware.bluetoothItem
    : /^(0|[1-9]\d*)$/.test(index) ? state.items[Number(index)] : null;
}

function selectedSecureBleItem() {
  // A loaded component takes priority over the application still in the picker.
  if(state.pkg?.architecture==='nrf52'&&(state.pkg.kind!=='application'||state.pkg.erase))return null;
  return selectedBleBoard();
}
function selectedBleBoard() {
  if (state.installMode !== 'update' || state.plan || continuingDeviceFlow() || restoreWorkflowBlocked() ||
      state.backupApplicationRequest || state.flashProgress || state.radioDefaults?.dirty || state.radioDefaults?.customizedBytes) return null;
  const item=bluetoothFirmwareSelection();
  if (item?.project !== 'MeshCore' || item.architecture !== 'nrf52' || item.action !== 'flash' ||
      !/\.zip$/i.test(item.name) || !secureBleTarget(item.bootloaderInfo)) return null;
  if (!$('hardware').value || item.hardware !== $('hardware').value) return null;
  if (state.bluetooth?.link.connected && bluetoothBoard()?.hardware !== item.hardware) return null;
  return item;
}

async function inspectBluetoothUpdate(item,device,prepared=null){
  let digest,bytes=wirelessPreparedBytes('bluetooth',item,device);
  if(item.local){
    bytes=bytes||state.localFirmware?.bytes;
    digest=item.sha256;
    const expected=$('expected-sha').value.trim().toLowerCase();
    if(!bytes||(expected&&expected!==digest))fail('Choose the original application ZIP again and check its SHA-256.');
  }else if(bytes)digest=state.wirelessDraft.sha256;
  else{
    notice('Checking the selected Bluetooth update…');
    bytes=await boundedFetch(item.url,{expectedSha256:prepared?.sha256||item.sha256||'',onVerified:proof=>{digest=proof.sha256;}});
  }
  const pkg=inspectFirmware(item.name,bytes);
  if(prepared&&pkg.sha256!==prepared.sha256)fail('The firmware changed. Use the original ZIP or discard the prepared update.');
  if(!digest||pkg.sha256!==digest)fail(item.local?'The local ZIP changed after inspection. Choose it again.':'The download did not match a verified release or mirror digest.');
  const check=assessFirmwareBoard({pkg,hardware:item.hardware,device,items:state.items});
  if(check.status==='mismatch')fail(check.reason);
  return {pkg,bytes,digest,packet:prepareUnsignedSecureDfu(pkg,secureBleTarget(item.bootloaderInfo))};
}

async function requestBluetoothDfu(session){
  const core=new MeshCore(session.link,{timeoutMs:3500});
  // The web transport needs FE59. Only retry the old spelling after an
  // explicit rejection. A missing reply can mean the radio already reset.
  for(const command of ['start ota secure','start ota']){
    if(!session.link.connected)return false;
    log('Bluetooth command sent: '+command);
    try{
      const reply=commonCliReplyState(await core.cli(command),command);
      if(/^OK - (?:Secure )?Bluetooth DFU scheduled$/i.test(reply.text))return true;
      if(reply.state!=='unsupported'&&!/^ERR: usage start ota\b/i.test(reply.text))return false;
    }catch(error){
      // The whole CLI opcode is absent on some older Companions.
      if(error?.meshcoreCommand===66&&error.meshcoreResponseCode===1&&error.meshcoreErrorCode===6)break;
      return false;
    }
  }
  return session.link.connected&&(await session.link.enterSecureDfu?.()||false);
}

function companionTrialCandidate(item,pkg){
  return (item?.local||['companionBle','companionFull'].includes(item?.role))?slotTrialImage(pkg):null;
}

function checkBackedUpAppSpace(pkg,backup,device){
  if(pkg?.architecture!=='nrf52'||pkg.kind!=='application'||pkg.erase||!device?.publicKey)return;
  const payload=backup?.archive?.payload;
  if(payload?.publicKey!==device.publicKey)return;
  const raw=(payload.cli||payload.replies)?.['get storage.layout'];
  if(typeof raw!=='string')return;
  const layout=/\bint:nrf52=(\d+)K app=0x([\da-f]+)-0x([\da-f]+) ifs=0x([\da-f]+)\+/i.exec(raw);
  if(!layout)return;
  const [,flash,base,end,ifs]=layout;
  const start=parseInt(base,16),limit=parseInt(end,16),fsStart=parseInt(ifs,16);
  if(start<=0||limit<=start||limit>fsStart||fsStart>=Number(flash)*1024)return;
  if(pkg.payload.length>limit-start)fail('This build would extend past the radio’s application space. Your settings backup is available. Choose a smaller build.');
}

async function tryCompanionSlotUpdate({link,device,candidate,pkg,current,beforeFinish,bluetooth=false}){
  if(device.pairMode?.mode==='paired')
    fail('A separate app is saved in A. Back up both apps and remove the pair in Dual boot before updating MeshCore.');
  if(!candidate&&!canReadBootSlots(device,pkg.architecture))return false;
  current();
  if(device.bootSlots?.unavailable==='layout')fail('The saved firmware uses a different storage layout. Reconnect with the original firmware before using these slots.');
  const radio=new MeshCore(link,{timeoutMs:10000});
  const probe=request=>supportsBluetoothSlotTrial(request,pkg.payload.length);
  const sendSlotCommand=async command=>{
    const reply=await bootSlotCommand(link,device,command);
    current();
    return cleanCliReply(reply,command);
  };
  let needsStorage=false;
  try{
    const supported=await probe((frame,code)=>radio.request(frame,code));
    current();
    if(!supported||!candidate)return false;
  }catch(error){
    current();
    if(error.meshcoreCommand!==0x4b||error.meshcoreErrorCode!==4)throw error;
    // The binary probe uses the same error for no store and an active transfer.
    if(!device.bootSlots?.storage||!device.bootSlots.loader){
      const reply=await sendSlotCommand('ota slots');
      if(reply==='DUALBOOT1 unavailable'){
        const status=await sendSlotCommand('ota status');
        if(status.startsWith('OTA | ')&&/\| bl:internal bl(?:rc|up):[0-9a-f]{2} \| no download \|/i.test(status))return false;
        if(status.startsWith('OTA seeder | install:disabled |'))
          fail('This firmware cannot confirm that its recovery slot is idle. Let any update finish. To update manually, enter DFU and select the bootloader.');
      }
      const slots=parseBootSlots(reply);
      if(slots?.unavailable==='layout')fail('The saved firmware uses a different storage layout. Reconnect with the original firmware before using these slots.');
      if(!slots?.storage)fail(/^ERR\b/i.test(reply)?reply:'The radio could not confirm space for a firmware update. Reconnect and try again.');
      if(!slots.loader&&slots.storage!=='unavailable')return false;
      device.bootSlots=slots;
    }
    needsStorage=true;
  }
  if(device.bootSlots?.storage){
    progress(0,'Checking space for the update…');
    const storageAction=action=>checkSlotStorage({action,expected:device.bootSlots,current,
      send:command=>bootSlotCommand(link,device,command),observed:slots=>{device.bootSlots=slots;}});
    await storageAction('check');
    if(!candidate&&['ready','owned','occupied','full'].includes(device.bootSlots.storage))return false;
    if(device.bootSlots.storage==='ready'&&device.bootSlots.loader){
      await storageAction('setup');
      if(device.bootSlots.storage==='owned'||device.bootSlots.unavailable)fail('The radio could not verify its reserved firmware slots. Reconnect and try again.');
    }
    current();
    if(['occupied','full'].includes(device.bootSlots.storage))return false;
    if(device.bootSlots.storage&&!device.bootSlots.loader&&device.bootSlots.storage!=='unavailable')return false;
    if(device.bootSlots.storage&&device.bootSlots.storage!=='owned')fail('The radio could not verify its firmware storage. Reconnect and try again.');
  }
  const request=async(frame,code)=>{
    // The first snapshot and the final readback can each take minutes on NOR or SD.
    radio.timeoutMs=[0x21,0x23].includes(frame[1])?300000:10000;
    try{return await radio.request(frame,code);}
    catch(error){
      if(error.meshcoreCommand===0x4b&&error.meshcoreErrorCode===4)
        fail('The radio is busy or could not reserve enough space. Let any transfer finish, then retry or select a smaller build.');
      if(error.meshcoreCommand===0x4b&&error.meshcoreErrorCode===5)
        fail('The radio could not write or verify the saved firmware. Check the storage and retry.');
      throw error;
    }
  };
  if(needsStorage){
    const supported=await probe(request);
    current();
    if(!supported)return false;
  }
  await withFlashProgress(pkg.name,'Saving the running firmware for recovery…',async recordBytes=>{
    $('flash-progress-warning').textContent='Keep this page open while the firmware is sent to the radio.';
    let lastPercent=-1;
    await sendBluetoothSlotTrial(candidate,{request,current,progress:(sent,total)=>{
      if(bluetooth)recordBytes(sent,total);
      const percent=Math.floor(100*sent/total);
      if(percent===lastPercent)return;
      lastPercent=percent;
      progress(sent/total,'Writing the update to external storage');
    },beforeFinish:async()=>{
      progress(1,'Checking the saved firmware before trial boot…');
      await beforeFinish(candidate.hash);
    }});
  },{completionAdvice:'The radio will try the new firmware and keep the previous version available for recovery.',
    failureAdvice:'Reconnect to check the running firmware. If the trial already started, let the radio finish restarting before trying again.'});
  return true;
}

async function tryUsbSlotUpdate(pkg){
  const device=state.device,item=state.item,port=state.port,generation=state.generation;
  if(!currentApplicationEvidence()||device?.role!=='companion'||!device.publicKey||!item||
      applicationBoard(device)?.hardware!==item.hardware||state.radioDefaults?.provenance)return false;
  const candidate=companionTrialCandidate(item,pkg);
  if(!candidate&&!canReadBootSlots(device,pkg.architecture))return false;
  const current=()=>{
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.device!==device||
        state.item!==item||state.installMode!=='update'||$('artifact').value===''||state.items[Number($('artifact').value)]!==item)
      fail('The radio or selected firmware changed. Reconnect before updating.');
  };
  current();
  const board=firmwareBoardAssessment(pkg);
  if(board.status==='mismatch')fail(board.reason);
  await acknowledgeFirmwareBoard(pkg,current);
  current();
  const staged=await linkOperation(async link=>{
    const live=await detectMeshCoreCompanion(link,{timeoutMs:7000});
    current();
    if(!live||live.publicKey!==device.publicKey)fail('Reconnect the same Companion before starting its update.');
    return tryCompanionSlotUpdate({link,device,candidate,pkg,current,
      beforeFinish:trialImageHash=>{
        // A reboot can drop USB before the last reply. Keep proof for reconnect.
        state.verification={...verificationRecord(pkg),trialImageHash};
        persistFlow('verification','meshfirmware.verifyApplication');
      }});
  });
  if(staged===true){
    state.finishedFirmware={kind:'application',sha256:pkg.sha256,verified:false};
    notice('Firmware saved. The radio is restarting to test the update.');
  }
  return staged;
}

async function sendBluetoothUpdate(device,packet,draft,recordBytes,bytes){
  const previous=state.wirelessDraft,bootloader=draft.component==='bootloader';
  const pending={...draft,phase:'unconfirmed'};
  let checkpoint=false;
  const beforeActivate=()=>{
    checkpoint=true;
    // Metadata is saved synchronously, without an image write on the DFU path.
    // Only the final protocol reply may advance this to 'transferred'.
    void savePreparedWirelessUpdate(pending);
  };
  try{
    await uploadSecureDfu(device,{...packet,onDiagnostic:log,onProgress:progress,onBytesConfirmed:recordBytes,beforeActivate});
  }catch(error){
    if(error.dfuUnconfirmed){
      state.wirelessVerifyMessage=null;
      await rememberWirelessUpdate(pending,previous&&state.wirelessImage?undefined:bytes);
      if(state.flashProgress)state.flashProgress[bootloader?'bootloader':'wireless']=true;
    }else if(previous===draft&&draft.phase==='handoff'){
      // Keep the original ZIP for a retry, but also let the user reconnect
      // to the application if the radio has left DFU.
      await rememberWirelessUpdate({...draft,interrupted:true});
    }else if(checkpoint){
      // A definite rejection leaves the previous handoff available.
      if(previous)await savePreparedWirelessUpdate(previous);
      else await clearPreparedWirelessUpdate();
    }
    throw error;
  }
  state.wirelessVerifyMessage=null;
  await rememberWirelessUpdate({...draft,phase:'transferred'});
  if(state.flashProgress)state.flashProgress[bootloader?'bootloader':'wireless']=true;
}

async function updateOverSecureBluetooth() {
  const item = selectedSecureBleItem();
  if (!item) fail('Choose the exact hardware and an nRF52 application under Update.');
  const target = secureBleTarget(item.bootloaderInfo);
  const session=state.bluetooth;
  const prepared=wirelessDraftMatches('bluetooth',item)?state.wirelessDraft:null;
  if(state.wirelessDraft&&!prepared)fail('The selected build differs from the prepared update. Reselect the original build or dismiss that update first.');
  if(session?.link.connected&&prepared?.publicKey&&session.device.publicKey!==prepared.publicKey)
    fail('The prepared update belongs to a different radio. Reconnect that radio or discard the prepared update.');
  if(prepared?.trialImageHash)return verifyWirelessUpdate();
  const preparing=session?.link.connected&&session.device.role==='companion'&&!prepared;
  const offlinePage=preparing?warmWirelessUpdatePage():null;
  if(bluetoothUpdateNeedsBackup(item)){
    const assertCurrent=()=>{
      if(selectedSecureBleItem()!==item||state.bluetooth!==session||!session.link.connected)fail('The Bluetooth radio or firmware changed. Review the update again.');
    };
    const result=await tryUpdateSettingsBackup(()=>captureBluetoothBackup({downloadFile:false}),assertCurrent);
    if(result)await downloadBluetoothSettingsBackup(result,assertCurrent);
    session.pendingBackup=null;
    if(result)session.backup=result;
    session.reviewedUpdate=item;
    bluetoothStatus(session);
  }
  if(preparing){
    const {pkg,bytes,digest}=await inspectBluetoothUpdate(item,session.device);
    if(state.bluetooth!==session||!session.link.connected||selectedSecureBleItem()!==item)fail('Reconnect the intended Companion before continuing.');
    checkBackedUpAppSpace(pkg,session.backup,session.device);
    const current=()=>{
      if(state.bluetooth!==session||!session.link.connected||bluetoothFirmwareSelection()!==item||$('hardware').value!==item.hardware)
        fail('The radio disconnected or the selected firmware changed. Reconnect to check the radio.');
    };
    let trialDraft;
    const staged=await tryCompanionSlotUpdate({link:session.link,device:session.device,candidate:companionTrialCandidate(item,pkg),pkg,current,bluetooth:true,
      beforeFinish:async trialImageHash=>{
        trialDraft={...wirelessDraftFor('bluetooth',item,session.device,'unconfirmed',digest),backupSaved:!!session.backup,trialImageHash};
        await rememberWirelessUpdate(trialDraft,bytes,session.backup?.archive);
        if(state.flashProgress)state.flashProgress.wireless=true;
      }});
    if(staged){
      await rememberWirelessUpdate({...trialDraft,phase:'transferred'});
      if(state.flashResult)state.flashResult.wireless=true;
      notice('Firmware saved. The radio is restarting to test the update.');
      return;
    }
    if(state.bluetooth!==session||!session.link.connected||selectedSecureBleItem()!==item)fail('Reconnect the intended Companion before continuing.');
    const draft={...wirelessDraftFor('bluetooth',item,session.device,'handoff',digest),backupSaved:!!session.backup,
      bootloaderVersion:session.device.bootloaderVersion};
    state.wirelessDfuRequested=false;
    const saved=await rememberWirelessUpdate(draft,bytes,session.backup?.archive);
    if(saved)await offlinePage;
    if(state.bluetooth!==session||!session.link.connected||selectedSecureBleItem()!==item)fail('Reconnect the intended Companion before continuing.');
    progress(1,session.backup?'Settings backup download requested. Starting Bluetooth update mode…':'Starting Bluetooth update mode…');
    state.wirelessDfuRequested=await requestBluetoothDfu(session);
    if(state.wirelessDfuRequested)await rememberWirelessUpdate({...draft,dfuRequested:true});
    progress(1,session.backup?'Settings backup download requested.':'Bluetooth update prepared.');
    notice('');
    return;
  }
  // iOS requires the Bluetooth chooser to open directly from the button click.
  let device;
  try { device = await chooseSecureDfuDevice(navigator.bluetooth, target.deviceName); }
  catch (error) {
    if (error.name !== 'NotFoundError') throw error;
    notice(`No bootloader selected. Disconnect other apps and choose ${target.deviceName}. If already in Legacy DFU, use Request Secure DFU under Switch Bluetooth DFU mode. On a running radio, try start ota secure.`);
    return;
  }
  clearBluetoothRecovery();
  if (device.name && device.name !== target.deviceName) fail(`Selected ${device.name}. Choose ${target.deviceName} for ${item.hardware}.`);
  const appDevice=session?.link.connected?session.device:null;
  const {pkg,packet,digest,bytes}=await inspectBluetoothUpdate(item,appDevice,prepared);
  if (selectedSecureBleItem() !== item) fail('The firmware selection changed. Select the bootloader again.');
  const approved = await confirm('Install this application over Bluetooth?',
    `${item.hardware}\n${pkg.name}\nSelected bootloader: ${device.name || 'unnamed Bluetooth device'}\nApplication SHA-256: ${pkg.payloadHash}`,
    (item.local?'Confirm this ZIP was built for the selected board. ':'')+'This replaces the running firmware. If interrupted, you may need USB to finish the update. '+(session?.backup||prepared?.backupSaved?'':'No settings backup was saved in this tab. ')+'Keep this page open and the radio powered during the transfer.',
    'FLASH BLUETOOTH',{detailLines:true,primaryAction:true});
  if (!approved) return;
  if (selectedSecureBleItem() !== item) fail('The firmware selection changed. Review the update again.');
  if(prepared&&!state.wirelessImage){
    await rememberWirelessUpdate(prepared,bytes);
    if(selectedSecureBleItem()!==item||state.wirelessDraft!==prepared)fail('The prepared update changed. Review the update again.');
  }
  const draft=prepared||wirelessDraftFor('bluetooth',item,appDevice,'transferred',digest);
  await withFlashProgress(pkg.name,'Connecting to the Bluetooth bootloader…',async recordBytes => {
    $('flash-progress-warning').textContent = 'Keep this page open and the radio powered until the Bluetooth transfer finishes.';
    const diagnostics=assessBootloaderVersion(prepared?.bootloaderVersion||appDevice?.bootloaderVersion,'2.4.15').status==='newer';
    await sendBluetoothUpdate(device,{...packet,diagnostics},draft,recordBytes,bytes);
  },{completionAdvice:'The Bluetooth bootloader accepted the application. Reconnect to the running radio to check its version.',
    failureAdvice:`Close this window. If ${target.deviceName} is still available, select it again to resume. If the app has restarted, use ${prepared?.phase==='unconfirmed'?$('reconnect-wireless').textContent:'Connect via Bluetooth'} to check the installed version.`});
  notice('Bluetooth transfer complete. Reconnect to the running radio to check its version.');
}
$('flash-secure-bluetooth').onclick = () => operation(updateOverSecureBluetooth);
$('save-bluetooth-update-backup').onclick=async()=>{
  const item=selectedSecureBleItem(),session=state.bluetooth;
  const backup=session?.backup;
  if(state.busy||!item||!backup||bluetoothBoard()?.hardware!==item.hardware)return;
  if(appleMobile&&navigator.share&&typeof File==='function'){
    const files=[new File([backup.json],backup.filename,{type:'application/json'})];
    try{
      if(navigator.canShare?.({files})){
        await navigator.share({files});
        return;
      }
    }catch(error){if(error.name==='AbortError')return;}
  }
  await downloadBluetoothSettingsBackup(backup);
};
$('view-bluetooth-update-backup').onclick=()=>{
  const backup=state.bluetooth?.backup;
  if(!backup)return;
  $('backup-json').value=backup.json;
  $('backup-json-view').hidden=false;
  $('backups').open=true;
};
function bluetoothUpdateItem(){
  const session=state.bluetooth,board=bluetoothNrfCompanion();
  if(!session?.link.connected||!board||
      state.installMode!=='update'||state.plan||restoreWorkflowBlocked()||state.verification||state.backupApplicationRequest)return null;
  const value=$('artifact').value;
  if(!/^(?:0|[1-9]\d*)$/.test(value))return null;
  const item=state.items[Number(value)];
  return item?.project==='MeshCore'&&item.architecture==='nrf52'&&item.hardware===board.hardware&&
    ['Keymind Cascade','MeshCore'].includes(item.provider)&&['companionFull','companionBle'].includes(item.role)&&
    item.action==='flash'&&/\.zip$/i.test(item.name)?item:null;
}
function bluetoothUpdateNeedsBackup(item){
  const session=state.bluetooth;
  return session?.link.connected&&session.device.role==='companion'&&bluetoothBoard()?.hardware===item.hardware&&!session.backup&&session.reviewedUpdate!==item;
}
function renderBluetoothStatus(session,compact=false){
  const {device,link,backup}=session;
  const meshtastic=isMeshtastic(device),family=meshtastic?'Meshtastic':'MeshCore';
  const identity=meshtastic?`!${device.nodeNum.toString(16).padStart(8,'0')}`:device.publicKey?.slice(0,12);
  const board=compact?null:bluetoothBoard(device);
  const details=(compact?[device.name||identity]:[family,board?.hardware||board?.model||device.model,device.name,device.version,identity]).filter(Boolean).join(' / ');
  const next=meshtastic?'Export settings with a Meshtastic client before changing firmware.':backup?'Settings backup available.':session.pendingBackup?'Settings backup kept in this tab.':'';
  const message=`${link.connected?'Bluetooth connected':'Bluetooth disconnected'}${details?': '+details:''}.${next?' '+next:''}`;
  if($('bluetooth-status').textContent!==message)$('bluetooth-status').textContent=message;
}
function bluetoothStatus(session){
  updateDualBootControls();
  if(!session.link.connected)renderBluetoothStatus(session);
  const summarized=updateBluetoothControls();
  syncRadioCheck();
  return summarized;
}
function bluetoothConnectionProgress(message){
  $('bluetooth-status').textContent=message;
  $('bluetooth-radio').hidden=false;
}
async function identifyBluetoothRadio(selected,includeDfu=false){
  for(let attempt=0;attempt<2;attempt++){
    let stage='connecting';
    const link=new RadioBluetoothLink(selected,()=>{if(state.bluetooth?.link===link)bluetoothStatus(state.bluetooth);},{
      includeDfu,
      preferCompanion:appleMobile&&/^MeshCore\b/i.test(selected.name||''),
      onDiscover:()=>{
        stage='finding the service';
        bluetoothConnectionProgress('Bluetooth connected. Finding the radio’s service…');
      },
    });
    try{
      await link.open();
      if(includeDfu && link.protocol==='dfu')return {link};
      stage='reading the radio identity';
      bluetoothConnectionProgress('Reading the radio’s identity and firmware version over Bluetooth…');
      const device=link.protocol==='meshtastic'?await detectMeshtasticBluetooth(link):await detectMeshCoreCompanion(link,{timeoutMs:7000});
      if(!link.connected)throw link.error||Object.assign(Error('The radio disconnected from Bluetooth.'),{code:'BLUETOOTH_DISCONNECTED'});
      if(!device||(!isMeshtastic(device)&&!(/^[a-f0-9]{64}$/.test(device.publicKey)&&/[1-9a-f]/.test(device.publicKey))))fail('The selected radio did not report a supported application identity over Bluetooth.');
      return {link,device};
    }catch(error){
      link.close();
      log(`Bluetooth stopped while ${stage}. ${error.message||String(error)}`);
      if(attempt||(error.code!=='BLUETOOTH_DISCONNECTED'&&error.name!=='NetworkError'))throw error;
      bluetoothConnectionProgress('Bluetooth connection interrupted. Reconnecting to the same radio…');
      await new Promise(resolve=>setTimeout(resolve,400));
    }
  }
}
async function connectBluetoothRadio({verification=false}={}){
  const previous=state.bluetooth;
  if(previous?.link.connected&&!verification){previous.link.close();bluetoothStatus(previous);return;}
  if(continuingDeviceFlow()||restoreWorkflowBlocked()||state.backupApplicationRequest)fail('Finish the pending USB operation before connecting a Bluetooth radio.');
  if(!navigator.bluetooth?.requestDevice)fail('Use Chrome on Android, Bluefy on iPhone or iPad, or a computer with Web Bluetooth.');
  let selected;
  const includeDfu=!verification&&$('auto-detect-board').checked&&!state.port&&!state.pkg&&!state.bootloaderBackup&&!state.wirelessDraft&&!state.plan;
  try{selected=await chooseBluetoothRadio(navigator.bluetooth,{includeDfu});}
  catch(error){
    const pickerClosed=error?.name==='NotFoundError'||error?.name==='AbortError';
    // Bluefy can reject with just a numeric code when its picker closes.
    const bluefyPickerClosed=appleMobile&&String(error?.message??error).trim()==='2';
    if(!pickerClosed&&!bluefyPickerClosed)throw error;
  }
  if(!selected){
    notice('No radio selected. If your radio didn’t appear, disconnect it in the MeshCore app and try again.');
    return chooserCancelled;
  }
  clearBluetoothRecovery();
  clearDfuPreset();
  if(state.loaderDetection?.source==='Bluetooth')state.loaderDetection=null;
  if(previous?.link.connected)previous.link.close();
  notice('');
  bluetoothConnectionProgress('Connecting over Bluetooth. Enter the radio PIN if prompted.');
  let link;
  try{
    let device;
    const generation=state.generation;
    ({link,device}=await identifyBluetoothRadio(selected,includeDfu));
    if(link.protocol==='dfu'){
      bluetoothConnectionProgress('Reading the installed Bluetooth bootloader…');
      const report=await readDfuRecovery(selected,link.dfuService);
      link.close();
      if(!includeDfu||state.port||state.generation!==generation)fail('The selected device changed. Connect again.');
      state.bluetooth=null;
      rememberLoader('Bluetooth',reportedLoader(report),selected);
      $('bluetooth-status').textContent='Bluetooth DFU read complete. Disconnected from the radio.';
      if(report.info?.image||report.info?.profile){
        cacheDfuSummary(report,'Bluetooth');
        log('Bluetooth DFU · '+state.dfuSummary.text);
        notice(recoverySummary(report.info));
      }else notice('Check the installed bootloader below. No firmware was written.');
      return;
    }
    const loader=verification&&state.wirelessDraft?.component==='bootloader'?state.wirelessDraft:null;
    if(loader&&(device.role!=='companion'||loader.publicKey!==device.publicKey||loader.model!==device.model))
      fail('Choose the same radio to verify its bootloader.');
    if(appleMobile)void prepareLocalBackupDownloads()?.catch(()=>{});
    const sameRadio=device.publicKey&&previous?.link.device.id===selected.id&&previous?.device.publicKey===device.publicKey;
    state.bluetooth={link,device,backup:sameRadio?previous.backup:null,
      appConfigChannels:sameRadio?previous.appConfigChannels:undefined};
    if ((loader || bluetoothNrfCompanion(device)) && device.protocol >= 14) {
      device.bootloaderVersion=await readCompanionBootloader(link);
      if(!link.connected)throw link.error||new Error('The radio disconnected while checking its bootloader.');
    }
    if (bluetoothNrfCompanion(device) && canReadBootSlots(device, 'nrf52')) {
      await probeBootSlots(link, device);
      if (!link.connected) throw link.error || new Error('The radio disconnected while reading its firmware slots.');
    }
    if(!verification){state.wifiCompanionUpdate=null;state.wifiCompanionExpansion=null;}
    const hardware=bluetoothBoard(device)?.hardware;
    if(!verification&&$('auto-detect-board').checked&&!state.pkg&&!$('artifact').value&&!$('hardware').value&&(!state.port||state.applicationProbeFailed)&&hardware&&Array.from($('hardware').options).some(option=>option.value===hardware)){
      $('hardware').value=hardware;
      filterCatalog('hardware');
      applyAutomaticSelections(device,{detectedHardware:hardware});
    }
    if(!verification&&!state.port&&(!hardware||!$('artifact').value))$('firmware-choices').open=true;
    const summarized=bluetoothStatus(state.bluetooth);
    notice(summarized?'':bluetoothNrfCompanion(device)?'Bluetooth Companion identified. Select its application under Update for Bluetooth installation options.'
      :wifiCompanionHardware(hardware)&&device.role==='companion'?'Bluetooth Companion identified. Select its Keymind Full Companion build to prepare a Wi-Fi update.'
      :'Bluetooth radio identified. Firmware installation uses the USB bootloader.');
    return state.bluetooth;
  }catch(error){
    link?.close();
    if(link&&state.bluetooth?.link===link)state.bluetooth=previous;
    if(link?.protocol==='dfu'){
      $('bluetooth-status').textContent='Could not read the Bluetooth bootloader. Choose hardware manually or try USB.';
      notice($('bluetooth-status').textContent);return;
    }
    if(previous)bluetoothStatus(previous);
    else $('bluetooth-status').textContent=error.code==='BLUETOOTH_DISCONNECTED'
      ?'The radio disconnected before it could be identified. Reconnect to the running radio and enter its PIN if prompted.'
      :error.code==='BLUETOOTH_APPLICATION_SERVICE'?'Disconnect the MeshCore app from the radio, then try connecting here again.'
      :'Bluetooth connection failed. Check the pairing PIN and disconnect any other client before retrying.';
    throw error;
  }
}
function contactNameRepairNote(payload){
  const count=payload.contactNamesRepaired;
  if(!count)return '';
  return count===1?' One contact name had invalid text and was repaired in the backup.':` ${count} contact names had invalid text and were repaired in the backup.`;
}
async function captureBluetoothBackup({downloadFile=true}={}){
  const session=state.bluetooth;
  if(continuingDeviceFlow()||restoreWorkflowBlocked()||!session?.link.connected||isMeshtastic(session.device))fail('Connect a running MeshCore Companion over Bluetooth before backing up.');
  let result=session.pendingBackup;
  if(!result){
    const archive=await new MeshCore(session.link).backup(progress,{appFormat:true,appChannels:session.appConfigChannels}),payload=verifyBackup(archive);
    if(!session.link.connected||state.bluetooth!==session||payload.publicKey!==session.device.publicKey)
      throw Object.assign(new Error('Bluetooth identity or connection changed during backup. Reconnect the intended Companion.'),{code:'BACKUP_IDENTITY_CHANGED'});
    const filename=`mc.config_backup.bluetooth.${new Date().toISOString().replace(/[:.]/g,'-')}.json`;
    result={archive,filename,coverage:backupCoverage(archive),json:JSON.stringify(archive,null,2)};
  }
  if(downloadFile){
    session.pendingBackup=null;
    session.backup=result;
    await downloadBluetoothSettingsBackup(result);
    bluetoothStatus(session);
  }
  return result;
}
$('connect-bluetooth').onclick=()=>operation(connectBluetoothRadio);
$('backup-bluetooth').onclick=()=>operation(captureBluetoothBackup);

async function verifiedApplicationDownload(item,device,isCurrent){
  let proof;
  notice('Downloading and checking the selected firmware...');
  const bytes=await boundedFetch(item.url,{expectedSha256:item.sha256||'',onVerified:result=>{proof=result.sha256;}});
  if(!isCurrent())fail('The radio or firmware changed during the download.');
  if(!proof||hash(bytes)!==proof)fail('This release has no verified download available for DFU.');
  const pkg=inspectFirmware(item.name,bytes);
  if(pkg.architecture!=='nrf52'||pkg.kind!=='application'||pkg.mode!==4||pkg.erase||pkg.destructive)fail('DFU downloads require an application-only nRF52 ZIP.');
  const check=assessFirmwareBoard({pkg,hardware:item.hardware,device,items:state.items});
  if(check.status==='mismatch')fail(check.reason);
  return {pkg,bytes};
}

function manualDfuItem(){
  const index=$('artifact').value;
  const item=/^(0|[1-9]\d*)$/.test(index)?state.items[Number(index)]:null;
  return item?.architecture==='nrf52'&&['Keymind Cascade','MeshCore'].includes(item.provider)&&
    matchesCatalogInstallMode(item,'update')&&secureBleTarget(item.bootloaderInfo)?item:null;
}
async function downloadDfuZip(nordic){
  const item=manualDfuItem();
  if(!item)fail('Choose the exact nRF52 application build first.');
  const {pkg,bytes}=await verifiedApplicationDownload(item,null,()=>manualDfuItem()===item);
  const name=nordic?item.name.replace(/\.zip$/i,'-secure-dfu.zip'):'legacy_'+item.name;
  download(name,nordic?nordicReleaseZip(pkg,item.bootloaderInfo):bytes,'application/zip');
  notice(nordic?'Open the Secure DFU ZIP in the Nordic app on standard OTAFIX 2.4.13 or later. On updated radios use start ota secure.'
    :'Use the Legacy ZIP for USB serial or Legacy Bluetooth DFU.');
}
for(const [id,nordic] of [['download-nordic-zip',true],['download-legacy-zip',false]]){
  $(id).onclick=()=>operation(()=>downloadDfuZip(nordic),{scrollNextStep:false,resumeWorkflow:false});
}

async function downloadBluetoothUpdate(){
  const item=bluetoothUpdateItem(),session=state.bluetooth;
  if(!item)fail('Connect the intended nRF52 Companion and choose its exact Bluetooth-capable Update build.');
  const {pkg,bytes}=await verifiedApplicationDownload(item,session.device,()=>state.bluetooth===session&&bluetoothUpdateItem()===item);
  const secure=nordicApplicationZip(pkg,item.bootloaderInfo,session.device.bootloaderVersion);
  download(secure?item.name.replace(/\.zip$/i,'-secure-dfu.zip'):item.name,secure||bytes,'application/zip');
  notice(`Downloaded the ${secure?'Secure':'Legacy'} DFU ZIP. Disconnect here, then open the ZIP in the Nordic DFU app and choose the same Companion.`);
}
$('download-bluetooth-update').onclick=()=>operation(downloadBluetoothUpdate,{scrollNextStep:false});

function wifiCompanionFirmware(item){
  return item?.project==='MeshCore'&&item.provider==='Keymind Cascade'&&item.role==='companionFull'&&
    item.architecture==='esp32'&&/\.bin$/i.test(item.name)&&matchesCatalogInstallMode(item,'update');
}
function wifiCompanionHardware(hardware){
  return !!hardware&&state.items.some(item=>item.hardware===hardware&&wifiCompanionFirmware(item));
}
function selectedWifiCompanionItem(){
  if(state.installMode!=='update'||state.plan||continuingDeviceFlow()||restoreWorkflowBlocked()||
      state.backupApplicationRequest||state.flashProgress||state.radioDefaults?.dirty||state.radioDefaults?.customizedBytes)return null;
  const index=$('artifact').value;
  if(!/^(0|[1-9]\d*)$/.test(index))return null;
  const item=state.items[Number(index)];
  return wifiCompanionFirmware(item)&&item.hardware===$('hardware').value?item:null;
}
function mergedCompanionItem(item){
  return item?.provider==='Keymind Cascade'&&item.role==='companionFull'&&item.architecture==='esp32'&&matchesCatalogInstallMode(item,'install')?item:null;
}
function selectedMergedCompanionItem(){
  return state.installMode==='install'&&$('artifact').value!==''?mergedCompanionItem(state.items[Number($('artifact').value)]):null;
}
function matchingMergedCompanionItem(application){
  const matches=state.items.filter(item=>mergedCompanionItem(item)&&modePairKey(item)===modePairKey(application));
  return matches.length===1?matches[0]:null;
}
function wantsMergedCompanionBackup(){
  return !!state.mergedPreserve&&selectedMergedCompanionItem()===state.mergedPreserve.item;
}
function pendingMergedCompanionRestore(expected=state.verification){
  const pending=state.mergedCompanionRestore;
  return pending&&pending.sha256===expected?.sha256?pending:null;
}
function wifiCompanionConnection(){
  if(state.port){
    const device=state.device;
    return {port:state.port,generation:state.generation,device,board:applicationBoard(device),
      connected:currentApplicationEvidence()&&!$('already-bootloader').checked};
  }
  const session=state.bluetooth;
  return {session,device:session?.device,board:bluetoothBoard(),connected:session?.link.connected===true};
}
function sameWifiCompanionConnection(target){
  return target.port?state.port===target.port&&state.generation===target.generation&&state.device===target.device
    :!state.port&&state.bluetooth===target.session;
}
function wifiCompanionReady(item=selectedWifiCompanionItem(),target=wifiCompanionConnection()){
  return !!item&&target.connected&&target.device?.role==='companion'&&target.device.protocol>=14&&target.board?.hardware===item.hardware;
}
function currentWifiCompanionUpdate(item=selectedWifiCompanionItem()){
  const update=state.wifiCompanionUpdate;
  if(update?.restored)return !state.port&&!state.bluetooth?.link.connected?update:null;
  return update&&sameWifiCompanionConnection(update.target)&&update.item===item?update:null;
}
function wifiCompanionCommand(target,command){
  const request=async link=>{
    if(target.port){
      const device=await detectMeshCoreCompanion(link);
      if(device.publicKey!==target.device.publicKey||device.model!==target.device.model||device.protocol<14)fail('Reconnect the intended Companion before continuing.');
    }
    if(!sameWifiCompanionConnection(target))fail('The connected Companion changed. Prepare the update again.');
    return new MeshCore(link,{timeoutMs:15000}).cli(command);
  };
  return target.port?linkOperation(request):request(target.session.link);
}
function hasDirectWifiUpload(update){
  return !!update?.identity&&!appleMobile&&'targetAddressSpace' in Request.prototype;
}
function updateWifiCompanionControls(){
  const target=wifiCompanionConnection(),{board,device}=target,item=selectedWifiCompanionItem(),update=currentWifiCompanionUpdate(item);
  const ready=wifiCompanionReady(item,target);
  const merged=selectedMergedCompanionItem();
  $('merged-companion-backup-option').hidden=!merged||!target.port||!target.connected||device?.role!=='companion'||board?.hardware!==merged.hardware;
  $('merged-companion-backup').checked=wantsMergedCompanionBackup();
  $('merged-companion-backup').disabled=state.busy||!!state.plan||continuingDeviceFlow();
  const section=$('wifi-companion-update'),status=$('wifi-companion-status');
  const relevant=!!update||wifiCompanionHardware($('hardware').value)||wifiCompanionHardware(board?.hardware);
  section.hidden=!relevant||state.installMode!=='update'||continuingDeviceFlow()||restoreWorkflowBlocked()||!!state.backupApplicationRequest;
  if(section.hidden)return;
  const prepare=$('prepare-wifi-companion'),start=$('start-wifi-companion'),save=$('save-wifi-companion');
  const expansion=item&&state.wifiCompanionExpansion?.item===item?state.wifiCompanionExpansion:null;
  if(update||expansion)section.open=true;
  $('wifi-companion-expansion').hidden=!expansion;
  $('wifi-companion-expansion-usb').hidden=!navigator.serial||!!state.port;
  $('wifi-companion-merged-usb').hidden=!expansion||!target.port||!target.connected||!matchingMergedCompanionItem(item);
  prepare.hidden=!ready||!!update||!!expansion;
  start.hidden=!ready||!update||!!update.url||!!expansion;
  start.textContent=update?.started?'Retry hotspot':update?.identity?'Start update hotspot':'Save firmware & start hotspot';
  const finished=!!update?.finished,bridge=!!update?.identity,manual=!!update?.downloadRequested;
  save.hidden=finished||(!manual&&!update?.url);
  save.textContent=manual?'Download firmware again':'Download BIN for manual upload';
  $('wifi-companion-help').hidden=save.hidden;
  $('wifi-companion-handoff').hidden=!update?.url;
  const open=$('open-wifi-companion');
  const direct=hasDirectWifiUpload(update);
  $('wifi-companion-upload').hidden=!update?.url||!direct||finished||!!update?.relayed;
  $('relay-wifi-companion').hidden=!update?.url||!bridge||finished;
  $('relay-wifi-companion').className=direct?'secondary':'primary';
  $('wifi-companion-manual-step').hidden=finished||(bridge&&!manual);
  open.hidden=finished||(bridge&&!manual);
  $('wifi-companion-address').hidden=open.hidden;
  $('wifi-companion-next').textContent=finished?`Reconnect over ${update.target.port||update.viaUsb?'USB':'Bluetooth'} to check the installed version.`
    :bridge?(direct?'Return here and use Send firmware. Allow local network access if asked.':'Return here and open the radio updater. Sign in as admin, then tap Upload and reboot.')
    :"Return here and open the radio's update page. Sign in as admin with the node's admin password.";
  if(update?.url){
    open.href=update.url;
    $('wifi-companion-file').textContent=update.item.name;
    $('wifi-companion-address').textContent=update.url;
  }else open.removeAttribute('href');
  status.textContent=expansion?.detail||update?.status||update?.error||(update?.url?'Hotspot started.'
    :update&&ready?`Firmware ${item.version} checked. ${bridge?'Start the hotspot to send it from this browser.':appleMobile?'Save the BIN to Files if your browser asks.':'Save the BIN to Downloads.'}`
      :!target.connected&&target.port?'Choose the running Companion application USB port to prepare Wi-Fi.'
      :!target.connected&&!navigator.bluetooth?.requestDevice?(appleMobile?'Open this flasher in Bluefy to connect and start the Wi-Fi update.':'Connect the Companion USB port or use a browser with Web Bluetooth.')
      :!target.connected?'Disconnect the radio in the MeshCore app, then connect here via Bluetooth or USB.'
      :device?.role!=='companion'||device.protocol<14?'This workflow needs a running MeshCore Companion with protocol 14 or later.'
      :board?.hardware!==$('hardware').value?'Select the detected hardware before choosing its update.'
      :!item?"Choose the connected board's Keymind Full Companion application build."
      :'The flasher will check the firmware and prepare a settings backup before starting Wi-Fi.');
}
async function prepareWifiCompanionUpdate(){
  const item=selectedWifiCompanionItem(),target=wifiCompanionConnection();
  if(!wifiCompanionReady(item,target))fail('Connect the matching ESP32 Companion and select its Keymind application update.');
  const offlinePage=warmWirelessUpdatePage();
  const assertCurrent=()=>{
    if(!sameWifiCompanionConnection(target)||selectedWifiCompanionItem()!==item||!wifiCompanionReady(item))fail('The radio or firmware selection changed. Prepare the update again.');
  };
  let proof,bytes=wirelessPreparedBytes('wifi',item,target.device);
  notice('Checking the selected Wi-Fi update file...');
  if(bytes)proof=state.wirelessDraft.sha256;
  else bytes=await boundedFetch(item.url,{expectedSha256:item.sha256||'',onVerified:result=>{proof=result.sha256;}});
  assertCurrent();
  const pkg=inspectFirmware(item.name,bytes);
  if(!proof||pkg.sha256!==proof||pkg.architecture!=='esp32'||pkg.merged||pkg.expert||pkg.destructive)fail('A verified ESP32 application-only BIN is required for this Wi-Fi update.');
  const check=assessFirmwareBoard({pkg,hardware:item.hardware,device:target.device,items:state.items});
  if(check.status==='mismatch')fail(check.reason);
  let identity=null;
  if(location.origin===WIFI_OTA_FLASHER_ORIGIN){
    const reply=await wifiCompanionCommand(target,WIFI_OTA_PREPARE);
    assertCurrent();
    const result=commonCliReplyState(reply,WIFI_OTA_PREPARE);
    if(result.state!=='unsupported'){
      try{
        if(result.state==='error')companionHotspotUrl(result.text);
        identity=wifiOtaIdentity(result.text);
        if(!identity)fail('The radio did not confirm its browser OTA identity. Update over USB.');
        checkWifiOtaImage(identity,pkg);
      }catch(error){
        if(error.wifiOtaExpansionRequired)state.wifiCompanionExpansion={item,detail:error.message,applicationBytes:pkg.payload.length};
        throw error;
      }
    }
  }
  const {port,device,session}=target;
  let archive=session?.backup?.archive;
  if(port||bluetoothUpdateNeedsBackup(item)){
    notice('Reading Companion settings...');
    const result=await tryUpdateSettingsBackup(()=>port?captureBackup({downloadFile:false,detectedDevice:device}):captureBluetoothBackup({downloadFile:false}),assertCurrent);
    if(result){
      archive=result.archive;
      if(port)saveUpdateBackup(result,assertCurrent,'USB backup');
      else await downloadBluetoothSettingsBackup(result,assertCurrent);
    }
    if(!port){
      session.pendingBackup=null;
      if(result)session.backup=result;
      session.reviewedUpdate=item;
      bluetoothStatus(session);
    }
  }
  assertCurrent();
  state.wifiCompanionUpdate={target,item,bytes,identity,downloadRequested:false,url:null,error:''};
  const saved=await rememberWirelessUpdate(wirelessDraftFor('wifi',item,device,'prepared',proof),bytes,archive);
  if(saved)await offlinePage;
  notice(identity?'Wi-Fi update is ready. Start the radio hotspot.':'Wi-Fi update is ready. Save the verified firmware and start the radio hotspot.');
}
function wifiUpdatePhase(update,phase){
  if(!wirelessDraftMatches('wifi',update.item))return Promise.resolve(false);
  const {identity,url,downloadRequested}=update;
  return rememberWirelessUpdate({...state.wirelessDraft,phase,wifi:{identity,url,downloadRequested,viaUsb:!!update.target.port||!!update.viaUsb}});
}
async function startWifiCompanionHotspot(){
  const update=currentWifiCompanionUpdate();
  if(!update||update.url||!wifiCompanionReady(update.item))fail('Prepare the Wi-Fi update for the connected Companion first.');
  if(!update.identity&&!update.downloadRequested){
    download(update.item.name,update.bytes);
    update.downloadRequested=true;
  }
  update.error='';
  update.started=true;
  notice('Starting MeshCore-OTA on the Companion...');
  const command=quickSettingPlan('wifi-ota-ap').commands[0];
  try{
    const reply=await wifiCompanionCommand(update.target,command);
    if(currentWifiCompanionUpdate()!==update)fail('The radio or firmware selection changed. Prepare the update again.');
    const url=companionHotspotUrl(commonCliReplyState(reply,command).text);
    if(update.identity&&new URL(url).origin!==WIFI_OTA_RADIO_ORIGIN)fail('The updater returned a different hotspot address. Review the radio before uploading.');
    update.url=url;
    await wifiUpdatePhase(update,'handoff');
  }catch(error){
    if(error.wifiOtaExpansionRequired)state.wifiCompanionExpansion={item:update.item,detail:error.message,applicationBytes:update.bytes.length};
    update.error=error.message;
    throw error;
  }
  notice('Hotspot started. Join MeshCore-OTA in Wi-Fi settings, then open the radio update page.');
}
$('prepare-wifi-companion').onclick=()=>operation(prepareWifiCompanionUpdate,{scrollNextStep:false,resumeWorkflow:false});
$('start-wifi-companion').onclick=()=>operation(startWifiCompanionHotspot,{scrollNextStep:false,resumeWorkflow:false});
$('wifi-companion-expansion-usb').onclick=()=>$('select-port').click();
$('wifi-companion-expansion-copy').onclick=()=>{
  revealPanel('advanced-options');
  $('copy-selection-link').scrollIntoView({block:'nearest'});
  void copySelectionLink();
};
$('save-wifi-companion').onclick=()=>{
  const update=currentWifiCompanionUpdate();
  if(state.busy||!update||update.finished||(!update.url&&!update.downloadRequested))return;
  download(update.item.name,update.bytes);
  update.downloadRequested=true;
  void wifiUpdatePhase(update,update.relayed?'relayed':'handoff');
  updateWifiCompanionControls();
};
$('wifi-companion-upload').onsubmit=event=>{
  event.preventDefault();
  if(state.busy)return;
  const field=$('wifi-companion-password'),password=field.value;
  field.value='';
  return operation(async()=>{
    const update=currentWifiCompanionUpdate();
    if(!update?.url||!hasDirectWifiUpload(update)||update.finished||update.relayed)return;
    update.popup=null;
    update.status='Checking the paired radio and sending firmware...';
    updateWifiCompanionControls();
    try{
      await sendWifiOta({identity:update.identity,bytes:update.bytes,password});
      update.finished=true;
      update.status='The radio accepted the firmware and is restarting.';
      await wifiUpdatePhase(update,'transferred');
    }catch(error){
      update.finished=!!error.wifiOtaUnconfirmed;
      update.status=error.message;
      if(update.finished)await wifiUpdatePhase(update,'unconfirmed');
      throw error;
    }
  },{scrollNextStep:false,resumeWorkflow:false});
};
$('relay-wifi-companion').onclick=()=>{
  const update=currentWifiCompanionUpdate();
  if(state.busy||!update?.url||!update.identity||update.finished)return;
  update.popup=window.open(update.url+'#meshfirmware','_blank');
  update.status=update.popup?'Sign in on the radio page to receive the verified firmware.':'Allow the browser to open the radio updater, then try again.';
  updateWifiCompanionControls();
};
window.addEventListener('message',event=>{
  const update=currentWifiCompanionUpdate(),data=event.data;
  if(state.busy||!update?.popup||update.finished||event.source!==update.popup||event.origin!==WIFI_OTA_RADIO_ORIGIN||
      data?.type!=='meshfw.ota.ready'||!sameWifiOtaIdentity(update.identity,data.identity))return;
  const bytes=update.bytes.slice().buffer;
  update.popup.postMessage({type:'meshfw.ota.image',identity:update.identity,name:update.item.name,bytes},WIFI_OTA_RADIO_ORIGIN,[bytes]);
  update.popup=null;
  update.relayed=true;
  update.status='Firmware sent to the radio page. Confirm the upload there.';
  void wifiUpdatePhase(update,'relayed');
  updateWifiCompanionControls();
  updateWirelessControls();
});

function forgetWirelessUpdate(){
  if(!state.wirelessDraft)return;
  state.wirelessDraft=null;
  state.wirelessImage=null;
  state.wirelessBackupProof=null;
  state.wirelessBackupArchive=null;
  state.wirelessRestoreTarget=null;
  state.wirelessVerifyMessage=null;
  state.wirelessDfuRequested=false;
  void clearPreparedWirelessUpdate();
}

async function restoreWirelessUpdate(){
  const saved=await loadPreparedWirelessUpdate();
  if(!saved||state.busy||state.wirelessDraft)return;
  const {update,bytes}=saved,{item,wifi}=update;
  if(!['bluetooth','wifi'].includes(update.method)||!['prepared','handoff','relayed','unconfirmed','transferred','unverified','verified'].includes(update.phase)||
    !item?.name||!item.hardware||(!item.version&&!(update.method==='bluetooth'&&item.local))||
    (update.publicKey&&!/^[a-f0-9]{64}$/.test(update.publicKey)))return;
  if(update.component==='bootloader'&&(update.method!=='bluetooth'||!['unconfirmed','transferred'].includes(update.phase)||
      !update.publicKey||!update.model||!/^\d+\.\d+\.\d+$/.test(item.version)))return;
  if(typeof update.settingsCheck==='string'&&update.settingsCheck.startsWith('Checked values match the backup:'))update.settingsCheck='';
  if(update.phase==='verified'&&update.settingsCheck)update.retrySettingsCheck=true;
  if(update.method==='wifi'&&['handoff','relayed'].includes(update.phase)){
    try{
      const url=companionHotspotUrl(`Started: ${wifi.url}; MeshCore-OTA`),pkg=inspectFirmware(item.name,bytes);
      if(!wifiCompanionFirmware(item)||pkg.architecture!=='esp32'||pkg.merged||pkg.expert||pkg.destructive||pkg.sha256!==update.sha256)return;
      const identity=wifi.identity;
      if(identity){
        if(new URL(url).origin!==WIFI_OTA_RADIO_ORIGIN||!wifiOtaIdentity(`OTA1 s=${identity.session} d=${identity.device} c=${identity.chip} slot=${identity.slot} hw=${identity.hardware}`))return;
        checkWifiOtaImage(identity,pkg);
      }
      state.wifiCompanionUpdate={target:{},restored:true,viaUsb:wifi.viaUsb,item,bytes,url,identity,downloadRequested:wifi.downloadRequested,relayed:update.phase==='relayed'};
    }catch{return;}
  }
  state.wirelessDraft=update;state.wirelessImage=bytes||null;
  state.wirelessDfuRequested=update.method==='bluetooth'&&update.dfuRequested===true;
  updateWifiCompanionControls();updateWirelessControls();
}

function canResumeBluetooth(item){
  const draft=state.wirelessDraft;
  return !!item && !!state.wirelessImage && draft?.phase==='unconfirmed' && !draft.trialImageHash &&
    !state.port && !state.bluetooth?.link.connected && wirelessDraftMatches('bluetooth',item);
}

function restoreWirelessCatalogSelection(){
  const draft=state.wirelessDraft;
  const canRefetch=draft?.method==='bluetooth'&&draft.phase==='handoff'&&!draft.item.local;
  if(!draft||(!state.wirelessImage&&!canRefetch)||state.busy||state.pkg||state.port||state.installMode!=='update'||
    (wirelessResultAvailable()&&draft.phase!=='unconfirmed')||draft.trialImageHash)return;
  const linked=linkedCatalogSelections();
  if(linked.build&&linked.build!==draft.item.name||linked.hardware&&linked.hardware!==draft.item.hardware)return;
  if(draft.method==='bluetooth'&&draft.item.local){
    try{
      const bytes=state.wirelessImage,pkg=inspectFirmware(draft.item.name,bytes);
      const bluetoothItem=localBluetoothItem(pkg,draft.item.hardware);
      if(!wirelessDraftMatches('bluetooth',bluetoothItem))return;
      $('provider').value='Custom';
      filterCatalog('provider');
      if(!Array.from($('hardware').options).some(option=>option.value===bluetoothItem.hardware))return;
      $('hardware').value=bluetoothItem.hardware;
      state.localFirmware={bytes,bluetoothItem};
      updateFirmwareSelectionSummary();
      controls();
    }catch{/* The saved file must pass the same inspection as a new selection. */}
    return;
  }
  const item=state.items.find(candidate=>wirelessDraftMatches(draft.method,candidate));
  if(!item)return;
  for(const id of ['provider','hardware','role','version']){
    if(!Array.from($(id).options).some(option=>option.value===item[id]))return;
    $(id).value=item[id];filterCatalog(id);
  }
  const index=String(state.items.indexOf(item));
  if(Array.from($('artifact').options).some(option=>option.value===index))$('artifact').value=index;
  updateDownload();updateFirmwareSelectionSummary();controls();
}

async function updateFirmware(){
  const loaded=loadedBluetoothBootloader();
  if(loaded){
    if(!loaded.secure)fail(loaded.label);
    return updateBluetoothBootloader(loaded);
  }
  let wifi=currentWifiCompanionUpdate();
  if(wifi?.url){
    if(wifi.identity&&!hasDirectWifiUpload(wifi))$('relay-wifi-companion').onclick();
    else if(wifi.identity)$('wifi-companion-password').focus?.();
    else window.open(wifi.url,'_blank','noopener,noreferrer');
    return;
  }
  if(state.wirelessDraft?.method==='bluetooth'&&state.wirelessDraft.phase==='handoff'){
    if(!bluetoothDfuHandoff())
      fail('The original Bluetooth update is unavailable. Dismiss it before choosing a new build.');
    return updateOverSecureBluetooth();
  }
  if(canResumeBluetooth(selectedSecureBleItem()))return updateOverSecureBluetooth();
  if(!state.port&&!state.bluetooth?.link.connected){
    const session=await connectBluetoothRadio();
    if(!session||session===chooserCancelled)return chooserCancelled;
  }
  const device=state.bluetooth?.link.connected?state.bluetooth.device:state.device,board=state.port?applicationBoard(device):bluetoothBoard(device);
  if(!device||device.role!=='companion'||!board?.hardware)fail('Connect the running Companion to identify its board.');
  if(state.wirelessDraft?.publicKey&&state.wirelessDraft.publicKey!==device.publicKey)
    fail('The prepared update belongs to a different radio. Reconnect that radio or discard the prepared update.');
  if($('hardware').value!==board.hardware)fail(`Select ${board.hardware} for the connected radio.`);
  if(!state.localFirmware&&!$('artifact').value)applyAutomaticSelections(device);
  if(wifiCompanionReady()){
    if(!wifi)await prepareWifiCompanionUpdate();
    await startWifiCompanionHotspot();
    $('wifi-companion-update').scrollIntoView?.({block:'nearest'});
    return;
  }
  if(selectedSecureBleItem()&&state.bluetooth?.link.connected)return updateOverSecureBluetooth();
  fail('Choose a wireless update build for this radio. Wi-Fi requires a Keymind Full Companion build.');
}

async function wirelessVerificationFailed(draft,device,message){
  state.wirelessRestoreTarget=null;
  state.wirelessVerifyMessage=message;
  if(draft.phase==='verified'&&(!draft.publicKey||device.publicKey===draft.publicKey)){
    // A later reading supersedes the saved success. Keep the backup and the
    // target, but never offer to resume a previously verified transfer.
    const {reportedVersion,settingsCheck,retrySettingsCheck,...target}=draft;
    if(draft.method==='wifi'&&state.wifiCompanionUpdate)state.wifiCompanionUpdate.status=message;
    if(!await rememberWirelessUpdate({...target,phase:'unverified'}))await clearPreparedWirelessUpdate();
  }
  notice(message);
}

async function verifyWirelessUpdate(){
  const draft=state.wirelessDraft;
  if(!draft||!canVerifyWireless())return;
  if(draft.component==='bootloader'){
    const radio=await connectBluetoothRadio({verification:true});
    if(!radio||radio===chooserCancelled||state.wirelessDraft!==draft)return chooserCancelled;
    const check=assessBootloaderVersion(radio.device.bootloaderVersion,draft.item.version);
    if(check.status==='current'){
      forgetWirelessUpdate();
      notice('Bootloader verified · OTAFIX '+check.installedVersion+'.');
    }else{
      state.wirelessVerifyMessage=check.installedVersion
        ?'The radio reports bootloader '+check.installedVersion+'. Expected OTAFIX '+draft.item.version+'.'
        :'The radio reconnected but did not report its bootloader version.';
      notice(state.wirelessVerifyMessage,true);
    }
    return;
  }
  // A fresh check must never leave the previous radio eligible for restore.
  state.wirelessRestoreTarget=null;
  let session=state.bluetooth,device;
  if(session?.link.connected&&(!draft.publicKey||session.device.publicKey===draft.publicKey)){
    device=await detectMeshCoreCompanion(session.link,{timeoutMs:7000});
  }else{
    session=await connectBluetoothRadio({verification:true});
    if(!session||session===chooserCancelled)return chooserCancelled;
    device=session.device;
  }
  if(state.wirelessDraft!==draft)return;
  const board=bluetoothBoard(device),reported=radioReportVersion(device?.version),expected=radioReportVersion(draft.item.version);
  if(device?.role!=='companion'||
    (board?.hardware!==draft.item.hardware&&!(draft.publicKey&&draft.model&&device.model===draft.model)))
    fail('Choose the same radio to check its installed version.');
  const versionMatches=reported&&expected&&reported.replace(/^v/i,'')===expected.replace(/^v/i,'');
  if(draft.trialImageHash){
    if(device.publicKey!==draft.publicKey)fail('Reconnect the same radio to check the trial firmware.');
    const slots=await readBootSlots(command=>bootSlotCommand(session.link,device,command));
    if(state.wirelessDraft!==draft||session!==state.bluetooth)return;
    if(slots?.active!=='A' || slots.A!==draft.trialImageHash.slice(0,8)){
      const expectedHash=draft.trialImageHash.slice(0,8);
      return wirelessVerificationFailed(draft,device,slots?.active==='A'&&slots.B===expectedHash
        ?'The previous firmware is running in slot A. The update is saved in slot B.'
        :slots?.active==='B'&&slots.B===expectedHash?'The update is running its startup check in slot B. Check again in a moment.'
        :'The radio has not confirmed the staged image as its running firmware. Check again after it finishes restarting.');
    }
  }
  if(!versionMatches){
    return wirelessVerificationFailed(draft,device,reported
      ?expected?`Radio reports ${reported}. Expected ${draft.item.version}.`:`Radio reports ${reported}. Compare this with your custom firmware's version.`
      :'The radio did not report an exact installed version.');
  }
  state.wirelessRestoreTarget={session,sha256:draft.sha256,device};
  $('wireless-restore').open=false;
  for(const section of Object.keys(wirelessRestoreSections))$('wireless-restore-'+section).checked=true;
  $('wireless-restore-identity').checked=false;
  if(draft.publicKey&&device.publicKey!==draft.publicKey){
    state.wirelessVerifyMessage='The radio identity differs from the backup. Confirm the intended radio before restoring settings.';
    if(wirelessRestoreContext())$('wireless-restore').open=true;
    notice(state.wirelessVerifyMessage);
    return;
  }
  const archive=wirelessBackupArchive(draft,device);
  const proof=state.wirelessBackupProof||(archive?companionBackupProof(archive):null);
  let comparison;
  let settingsCheck='To compare settings, import the pre-update JSON under Backup & restore.',retrySettingsCheck=true;
  if(proof?.publicKey===device.publicKey){
    try{
      notice('Comparing the radio with its settings backup…');
      comparison=await new MeshCore(session.link).verifySavedData(proof,{version:device.version,onProgress:notice});
      const messages=[];
      for(const [key,label] of [['contacts','Contacts'],['channels','Channels']]){
        const {matches,found,expected}=comparison[key];
        if(!matches)messages.push(`${label} differ (${found} on radio, ${expected} in backup).`);
      }
      if(!comparison.settings)messages.push('Node or radio settings differ.');
      settingsCheck=messages.join(' ');
      retrySettingsCheck=false;
    }catch{
      retrySettingsCheck=true;
      settingsCheck='The settings comparison stopped before it could finish.';
    }
  }
  if(state.wirelessDraft!==draft)return;
  if(!retrySettingsCheck){
    if(!settingsCheck)state.wirelessRestoreTarget=null;
    else if(wirelessRestoreContext()){
      for(const section of Object.keys(wirelessRestoreSections))
        $('wireless-restore-'+section).checked=section==='settings'?!comparison.settings:!comparison[section].matches;
      $('wireless-restore').open=true;
    }
  }
  state.wirelessVerifyMessage=null;
  await rememberWirelessUpdate({...draft,phase:'verified',reportedVersion:reported,settingsCheck,retrySettingsCheck});
  if(state.wifiCompanionUpdate){state.wifiCompanionUpdate.finished=true;state.wifiCompanionUpdate.status=`Installed version verified: ${reported}.`;}
  notice([`Installed version verified: ${reported}.`,settingsCheck].filter(Boolean).join(' '));
}
async function restoreWirelessSettings(){
  const context=wirelessRestoreContext();
  if(!context)fail('Reconnect to the running radio and load its settings backup.');
  const {draft,target,session,archive,canReplace}=context;
  const sections=Object.keys(wirelessRestoreSections).filter(section=>$('wireless-restore-'+section).checked);
  const replaceIdentity=canReplace&&$('wireless-restore-identity').checked;
  if(!sections.length&&!replaceIdentity)fail('Choose at least one backup section.');
  const expectedTargetPublicKey=target.device.publicKey;
  const otherIdentity=expectedTargetPublicKey!==archive.payload.publicKey;
  const names=sections.map(section=>wirelessRestoreSections[section]);
  if(replaceIdentity)names.push('Original node identity');
  const assertCurrent=()=>{
    const current=wirelessRestoreContext();
    if(current?.target!==target||current?.draft!==draft||current?.archive!==archive)
      fail('The radio or backup changed. Restore stopped.');
  };
  const detail=[target.device.name||target.device.model,...names].join('\n');
  const notes=[
    otherIdentity?'Confirm that the connected radio is the one you intend to restore.':'',
    sections.includes('channels')?'Saved channel slots replace the current slots.':'',
    sections.includes('contacts')?'Saved contacts are added or updated.':'',
    replaceIdentity?'The radio will use the identity from the backup.':'',
  ].filter(Boolean).join(' ');
  if(!await confirm('Restore selected backup settings?',detail,notes,`RESTORE ${archive.payload.publicKey.slice(0,8)}`,{detailLines:true,primaryAction:true}))return;
  assertCurrent();
  const link={};
  for(const method of ['writeFrame','readFrame'])link[method]=async(...args)=>{
    assertCurrent();
    const value=await session.link[method](...args);
    assertCurrent();
    return value;
  };
  let result;
  try{
    result=await new MeshCore(link).restore(archive,{
      sections,replaceIdentity,expectedTargetPublicKey,keepTargetIdentity:otherIdentity&&!replaceIdentity,
    },progress);
  }catch(error){
    throw new Error(`Restore stopped. Earlier settings may already have changed. ${error.message}`,{cause:error});
  }
  if(replaceIdentity)target.device.publicKey=session.device.publicKey=archive.payload.publicKey;
  const settingsCheck=[`Restored and checked ${names.join(', ')}.`,...result.warnings].join(' ');
  await rememberWirelessUpdate({...draft,settingsCheck,retrySettingsCheck:true});
  $('wireless-restore').open=false;
  state.wirelessVerifyMessage=settingsCheck;
  notice(settingsCheck);
}
for(const section of [...Object.keys(wirelessRestoreSections),'identity'])
  $('wireless-restore-'+section).onchange=syncWirelessRestore;
$('apply-wireless-restore').onclick=()=>operation(restoreWirelessSettings,{scrollNextStep:false,resumeWorkflow:false});
function useUsbUpdateButton(){
  return !!state.port&&!isMeshtastic()&&!!state.detectedHardware&&state.detectedHardware===$('hardware').value&&
    $('artifact').value!==''&&state.installMode==='update'&&!continuingDeviceFlow()&&!state.nrfPrepareResume&&
    !state.localFirmware&&!state.pkg?.expert&&!state.pkg?.destructive&&!state.pkg?.erase&&
    !currentWifiCompanionUpdate()?.url&&!wirelessResultAvailable()&&!completedFirmwareSelection();
}
$('update-firmware').onclick=()=>useUsbUpdateButton()?$('flash').onclick():operation(updateFirmware,{resumeWorkflow:false});
$('reconnect-wireless').onclick=()=>operation(verifyWirelessUpdate,{resumeWorkflow:false});
$('dismiss-wireless').onclick=()=>{
  if(state.busy)return;
  if(loadedBluetoothBootloader()){
    clearLoadedBootloader();notice('');$('progress').hidden=$('progress-label').hidden=true;controls();return;
  }
  forgetWirelessUpdate();state.wifiCompanionUpdate=null;controls();
};
$('merged-companion-backup').onchange=()=>{
  if(state.busy||state.plan||continuingDeviceFlow())return;
  state.mergedPreserve=$('merged-companion-backup').checked?{item:selectedMergedCompanionItem()}:null;
  state.backupApproved=null;
  controls();
};
$('wifi-companion-merged-usb').onclick=()=>operation(async()=>{
  const item=selectedWifiCompanionItem(),target=wifiCompanionConnection();
  if(!item||!target.port||!wifiCompanionReady(item,target))fail('Connect the intended running Companion over USB first.');
  const expansion=state.wifiCompanionExpansion;
  if(expansion?.item!==item)fail('Check this Companion\'s Wi-Fi update slot before changing its partition layout.');
  const merged=matchingMergedCompanionItem(item);
  if(!merged)fail('The exact release does not have a matched merged USB image.');
  await setInstallMode('install');
  if(selectedMergedCompanionItem()!==merged||!sameWifiCompanionConnection(target))fail('The selected Companion or paired merged build changed. Review the selection again.');
  state.mergedPreserve={item:merged,applicationBytes:expansion.applicationBytes};
  await reviewAndFlashSelectedFirmware();
},{reportStage:'Merged USB update'});
$('bluetooth-hardware').onclick=()=>{
  if(state.busy||continuingDeviceFlow()||restoreWorkflowBlocked()||state.backupApplicationRequest)return;
  const hardware=bluetoothBoard()?.hardware;
  if(!hardware||!Array.from($('hardware').options).some(option=>option.value===hardware))return;
  $('hardware').value=hardware;
  return $('hardware').onchange();
};
async function readSelectedBootloaderInfo(){
  const layoutOnly=preparedNrfLayoutCheck(),available=layoutOnly?preparedNrfLayoutCheck:bootloaderInfoAvailable;
  if(!available())fail('Select an unidentified radio or its DFU USB port first. Finish any pending write, recovery or verification before reading a bootloader file.');
  const port=state.port,generation=state.generation,pkg=state.pkg,plan=state.plan;
  const file=await chooseBootloaderInfoFile({window,document,maxBytes:8192});if(!file)return;
  if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.plan!==plan||!available())fail('Selected radio or workflow changed while the file chooser was open. No file evidence was retained; choose the same radio and try again.');
  if(layoutOnly){
    state.nrfSoftDeviceInfo=null;
    const {softDevice,version}=parseBootloaderInfo(file.text);
    if(softDevice&&softDevice!=='not found')state.nrfSoftDeviceInfo=Object.freeze({port,softDevice,version});
    notice(nrfSoftDeviceWarning(pkg,selectedNrfSoftDevice())||(state.nrfSoftDeviceInfo?'SoftDevice information read for flash review.':'This INFO_UF2.TXT does not report an installed SoftDevice. You can still continue.'));return;
  }
  let info;try{info=parseBootloaderInfo(file.text);}catch(error){clearBootloaderInfoEvidence();state.device=null;state.detectedHardware=null;state.boardDetected=false;state.applicationProbeFailed=true;delete state.manualSelections.hardware;resetAutomaticBoardSelection('The bootloader file was invalid. No previous automatic board choice was retained.');throw error;}
  const result=detectBootloaderBoard({items:state.items,info,usbInfo:port.getInfo()});
  const direct=state.loaderDetection?.source==='USB'?state.loaderDetection:null;
  clearBackupJson();state.backup=null;state.backupApproved=null;state.knownApplicationPort=null;state.autoVerifyAttempt=null;invalidateFirmwareSelection();
  delete state.manualSelections.hardware;
  if(info.softDevice&&info.softDevice!=='not found')state.nrfSoftDeviceInfo=Object.freeze({port,softDevice:info.softDevice});else state.nrfSoftDeviceInfo=null;
  state.bootloaderInfo={info,port,generation:state.generation};state.device={firmwareFamily:'bootloader',role:'bootloader',model:result.model||info.model||'Bootloader information',name:result.model||info.model||'Bootloader information',version:'',publicKey:null,catalogRole:null,architecture:result.hardware?'nrf52':undefined,bootloaderVersion:null,usbMode:null,usbModeStatus:'unavailable'};
  state.boardDetected=true;state.applicationProbeFailed=false;
  $('device-name').textContent=state.device.name;$('device-meta').textContent=`Read from INFO_UF2.TXT${info.version?' · bootloader '+info.version:''} · USB device identity and mode are not verified`;
  selectDetectedBoard();notice(result.hardware?`Read INFO_UF2.TXT and selected ${result.hardware}. ${bootloaderInfoWarning}`:result.reason+' '+bootloaderInfoWarning);
  if($('auto-detect-board').checked&&dfuIds.has(portId(port))){
    const fileIdentity=fileLoader(info,portId(port));
    if(direct){
      const live=direct.installed;
      const agrees=live&&fileIdentity&&['id','version','fwid'].every(key=>live[key]===fileIdentity[key]);
      rememberLoader('USB',agrees?live:null);
    }else if(fileIdentity)rememberLoader('INFO_UF2.TXT',fileIdentity);
  }
}
async function readApplication(link,{verification=null,reportOnly=false,expectedCompanionKey=null}={}) {
  const port=state.port,generation=state.generation,assertCurrent=()=>{
    if(state.port!==port||state.generation!==generation)fail('Selected port changed or disconnected while reading the node. Re-select and detect again.');
    if(verification&&state.verification!==verification)fail('The firmware awaiting startup verification changed.');
  };
  const afterNrfTransfer=verification?.architecture==='nrf52';
  const afterEspMergedTransfer=!!pendingMergedCompanionRestore(verification)||
    (verification?.architecture==='esp32'&&verification.espMerged===true&&['common-cli','companion'].includes(verification.role));
  const observedRomBoot=link.startupEvidence?.observedRomBoot===true;
  const verificationStartup=afterNrfTransfer||afterEspMergedTransfer;
  const detection=reportOnly?null:applicationDetectionProgress(assertCurrent,{afterTransfer:verificationStartup&&!observedRomBoot});
  let device;
  try{
    detection?.onProgress({stage:verificationStartup||observedRomBoot?'startup':'meshcore'});
    device=expectedCompanionKey===null
      ?await detectApplication(link,{assertCurrent,onProgress:detection?.onProgress,afterNrfTransfer,afterEspMergedTransfer,meshCoreOnly:afterEspMergedTransfer})
      :{...await detectMeshCore(link,{expectedCompanionKey,assertCurrent}),firmwareFamily:'meshcore'};
  }
  finally{detection?.finish(!!device);}
  assertCurrent();
  const board=applicationBoard(device);
  if(isMeshtastic(device)){
    if(board.model)device.model=board.model;
    if(!reportOnly)log(`Meshtastic identity: hardware enum ${device.meshtasticHardware}${device.meshtasticPioEnv?' · local build '+device.meshtasticPioEnv:''}. ${board.reason}`);
  }
  const architectures=new Set(state.items.filter(i=>i.hardware===board.hardware).map(i=>i.architecture));
  if(board.hardware&&architectures.size===1)device.architecture=[...architectures][0];
  else if(!device.architecture&&board.architecture==='nrf52')device.architecture='nrf52';
  device.bootloaderVersion=null;
  device.usbMode=null;
  device.usbModeStatus='unavailable';device.usbModeFallback=null;
  if(device.architecture==='esp32'&&/^[a-f0-9]{64}$/i.test(device.publicKey||'')&&['303a:1001','303a:0002','2886:0059'].includes(portId(port))&&!$('already-bootloader').checked){
    try{
      const command='get usb.mode';
      const reply=device.role==='common-cli'?await link.command(command,350):device.role==='companion'&&device.protocol>=14?await new MeshCore(link,{timeoutMs:700}).cli(command):null;
      const cleaned=cleanCliReply(reply,command);device.usbMode=parseUsbMode(cleaned);
      device.usbModeStatus=device.usbMode?(device.usbMode==='unknown'?'unknown':'reported'):!cleaned||/^(?:(?:error\s*[:\-]\s*)?(?:unknown command|unsupported(?: command)?|not supported|not implemented|invalid command))[.!]?$/i.test(cleaned)?'unsupported':'malformed';
    }catch{/* Older firmware can omit this read-only capability without failing detection. */}
    if(state.port!==port||state.generation!==generation)fail('Selected port changed or disconnected while checking the USB mode. Re-select and detect again.');
  }
  if(board.hardware&&/^[a-f0-9]{64}$/i.test(device.publicKey||'')&&['unavailable','unsupported'].includes(device.usbModeStatus)&&!$('already-bootloader').checked&&!dfuIds.has(portId(port))){
    device.usbModeFallback=lookupUsbConnectionMap({map:usbConnectionMap,hardware:board.hardware,device,usbInfo:port?.getInfo()||{}});
  }
  if(!isMeshtastic(device)&&device.architecture==='nrf52'&&!dfuIds.has(portId(port))&&!$('already-bootloader').checked){
    try{
      const command='get bootloader.ver';
      if(device.role==='common-cli')device.bootloaderVersion=cleanCliReply(await link.command(command,350),command);
      else if(device.role==='companion'&&device.protocol>=14)device.bootloaderVersion=await readCompanionBootloader(link);
    }catch{/* Optional read-only version reporting must never block application updates. */}
    if(state.port!==port||state.generation!==generation)fail('Selected port changed or disconnected while checking the bootloader. Re-select and detect again.');
    // Only CommonCLI exposes this optional read-only status. Version alone
    // cannot distinguish the base and Sense bootloaders.
    if(!reportOnly&&board.hardware==='Seeed Studio Xiao nRF52 WIO'&&device.role==='common-cli'){
      try{const command='ota bootloader status',reply=await link.command(command,1500);device.xiaoBootloaderProfile=/^(?:R|TEST)_/i.test(device.bootloaderVersion||'')?null:xiaoInstalledStatus(cleanCliReply(reply,command));}catch{device.xiaoBootloaderProfile=null;}
      if(state.port!==port||state.generation!==generation)fail('Selected port changed or disconnected while checking the bootloader identity. Re-select and detect again.');
    }
    if (!reportOnly && canReadBootSlots(device, device.architecture)) {
      await probeBootSlots(link, device);
    }
  }
  assertCurrent();
  if(reportOnly)return device;
  state.device=device;
  state.nrfDfuPortRequired=null;
  state.portLabelEvidence={port,device};
  state.bootloaderInfo=null;state.nrfSoftDeviceInfo=null;state.applicationProbeFailed=false;
  if(isMeshtastic(device))state.knownApplicationPort=null;
  updateConnectionChoice();
  if(!state.verification&&!dfuIds.has(portId(port))&&!$('already-bootloader').checked&&/^[a-f0-9]{64}$/i.test(device.publicKey||''))state.knownApplicationPort={port,publicKey:device.publicKey,available:true};
  refreshFirmwareWarnings();
  $('device-name').textContent=device.name||device.model||(isMeshtastic(device)?'Meshtastic':'MeshCore');$('device-meta').textContent=isMeshtastic(device)?`Meshtastic · ${device.model} · ${device.version||'version not reported'}${device.meshtasticRoleName?' · '+device.meshtasticRoleName.replaceAll('_',' '):''} · settings do not transfer to MeshCore`:meshCoreDeviceSummary(device);
  return device;
}
function selectDetectedBoard() {
  const result=applicationBoard();let rememberedHardware='';
  if(isRunningWadameshTak(state.device)&&isWadamesh($('provider').value)&&installModeSource?.kind==='provider'&&!installModeLocked()&&!continuingDeviceFlow()){
    state.installMode='update';installModeSource=null;syncInstallMode();filterCatalog('provider');
  }
  if(result.hardware){
    state.detectedHardware=result.hardware;
    if(result.source==='application-radio'&&state.manualSelections.hardware&&state.manualSelections.hardware!==result.hardware){
      for(const key of ['hardware','role','version'])delete state.manualSelections[key];
    }
    const architectures=new Set(state.items.filter(i=>i.hardware===result.hardware).map(i=>i.architecture));
    if(architectures.size===1&&state.device)state.device.architecture=[...architectures][0];
    applyDefaultProvider(result.hardware);
    const provider=$('provider').value;
    if(provider&&provider!=='Custom'&&!state.items.some(i=>i.provider===provider&&i.hardware===result.hardware))$('provider').value='';
    if($('hardware').value!==result.hardware){$('role').value='';$('version').value='';}
    $('hardware').value='';filterCatalog('provider');$('hardware').value=result.hardware;filterCatalog('hardware');
  }else if($('auto-detect-board').checked){
    const previousAutomaticHardware=state.detectedHardware&&!Object.hasOwn(state.manualSelections,'hardware');
    state.detectedHardware=null;
    if(previousAutomaticHardware&&!continuingDeviceFlow())resetAutomaticBoardSelection(result.reason);
    else {
      if(state.pkg&&state.item?.role&&!continuingDeviceFlow())invalidateFirmwareSelection();
    }
    if(isRunningWadameshTak(state.device))applyDefaultProvider();
    filterCatalog('provider');
    const saved=result.source!=='application-radio'&&!state.manualSelections.hardware&&currentApplicationEvidence()&&isWadamesh($('provider').value)?recallPagerVariant({storage:localStorage,device:state.device,items:state.items}):null;
    if(saved&&[...$('hardware').options].some(option=>option.value===saved)){
      rememberedHardware=saved;state.manualSelections.hardware=saved;$('hardware').value=saved;filterCatalog('hardware');
    }
    updateFirmwareSelectionSummary({reason:result.reason+(state.pkg?` Manual file ${state.pkg.name} remains loaded; review it explicitly.`:' Choose the exact hardware manually.')});
    $('firmware-choices').open=true;
  }
  $('board-detection').textContent=rememberedHardware?`Selected ${rememberedHardware} from your earlier choice for this public identity. Confirm the physical radio variant before writing; an identity can be moved to another board. No image was loaded.`:result.hardware?`Selected ${result.hardware} from ${result.source==='application-radio'?"the running firmware's radio chip report":isBootloaderInfo()?'the selected INFO_UF2.TXT file':isMeshtastic()?'the connected Meshtastic node’s hardware report':"the running firmware's model"}. Check the physical board before writing; an incorrectly installed firmware or file from another device can report the wrong model. No image was loaded.`:`${result.reason}${result.candidates.length?' Candidates: '+result.candidates.join(', ')+'.':''}`;
  if($('auto-detect-board').checked&&(result.hardware||rememberedHardware))applyAutomaticSelections(state.device,{detectedHardware:result.hardware});
  else if(!$('auto-detect-board').checked)updateFirmwareSelectionSummary();
  updateConnectionChoice();
  return result;
}
function applyAutomaticSelections(device=state.device,{detectedHardware}={}){
  if(!$('auto-detect-board').checked)return;
  if($('provider').value==='Custom'){updateFirmwareSelectionSummary();controls();return;}
  applyDefaultProvider();
  const result=chooseFirmware({items:state.items,device:device||{},hardware:$('hardware').value,provider:state.pkg||installModeLocked()||continuingDeviceFlow()?$('provider').value:'',...state.manualSelections,installMode:state.installMode,architecture:catalogArchitecture()});
  const selected=result.artifactIndex===null?null:state.items[result.artifactIndex];
  if(state.pkg&&(!selected||state.item?.name!==selected.name||state.item?.url!==selected.url)){
    if(state.esp)fail('Close the current inspected session before changing the automatic firmware selection.');
    invalidateFirmwareSelection();
  }
  for(const id of ['provider','hardware','role','version']){
    const value=result.selections[id];$(id).value=[...$(id).options].some(o=>o.value===value)?value:'';
    filterCatalog(id,{suggestedBuild:id==='version'?selected:null});
  }
  if(result.artifactIndex!==null&&[...$('artifact').options].some(o=>o.value===String(result.artifactIndex)))$('artifact').value=String(result.artifactIndex);
  const item=result.artifactIndex===null?null:state.items[result.artifactIndex];
  updateFirmwareSelectionSummary({item,automatic:true,reason:result.reason});
  if(!item)$('firmware-choices').open=true;
  else if(item.hardware===detectedHardware&&state.installMode==='update'&&!isMeshtastic(device))$('firmware-choices').open=false;
  updateDownload();controls();return result;
}
function updateFirmwareSelectionSummary({item,automatic=false,reason=''}={}) {
  const finished=completedFirmwareSelection();
  if(finished?.verified&&!state.verification&&!state.handoff&&!state.recovery&&!state.espRecovery&&!state.migration){
    $('automatic-summary').textContent=[`Installed firmware startup verified: ${state.device?.name||state.device?.model||'MeshCore'}.`,state.device?.version,finished.name||state.pkg?.name,'No further flashing is required. Choose a new device or explicitly select another firmware build to start a new update.'].filter(Boolean).join('\n');
    return;
  }
  if(item===undefined)item=$('artifact').value?state.items[Number($('artifact').value)]:null;
  const hardware=$('hardware').value,fields=['hardware','provider','role','version'].map(id=>$(id).value).filter(Boolean);
  const mismatch=state.port&&state.device&&state.detectedHardware&&hardware&&hardware!==state.detectedHardware
    ?`The connected node reports ${state.detectedHardware}; the selected firmware target is ${hardware}. Changing Hardware does not change the USB port. Choose the other radio's USB port to switch connected devices.`:'';
  const detail=item?.role?`${item.hardware} · ${item.provider} · ${item.title||item.role} · ${item.version}\n${item.name}\n${state.installMode==='install'?'Erase & new install selected.':automatic?'Write-only update selected.':'Manual firmware selection.'} Review & flash checks the firmware and backs up supported settings before confirmation.`
    :state.pkg?`${state.pkg.name}\nValidated image loaded. Manually review it against the connected radio before preparing and flashing. Nothing is written until you confirm.`
    :[fields.length?`Firmware target: ${fields.join(' · ')}.`:'',reason||'Choose hardware, role and a firmware artifact. No image has been loaded or written.'].filter(Boolean).join('\n');
  $('automatic-summary').textContent=[isBootloaderInfo()?bootloaderInfoWarning:isMeshtastic()?meshtasticMigrationWarning:'',item&&!state.pkg?firmwareDowngradeWarning(null,item):'',mismatch,detail].filter(Boolean).join('\n');
}
function continuingDeviceFlow(){return !!(state.migrationApproval||state.handoff||state.recovery||state.espRecovery||state.migration||state.verification);}
function resetAutomaticBoardSelection(message) {
  // A deliberately loaded custom file is not an automatic board match. Keep
  // it labelled as manual, but discard a prior board's catalog image/plan.
  const manualFile=state.pkg&&!state.item?.role?state.pkg.name:'';
  if(!manualFile)invalidateFirmwareSelection();
  clearAutomaticSha();
  for(const id of ['provider','hardware','role','version'])$(id).value='';
  filterCatalog();
  const provider=state.manualSelections.provider;
  if(provider&&[...$('provider').options].some(o=>o.value===provider)){$('provider').value=provider;filterCatalog('provider');}
  $('automatic-summary').textContent=message+(manualFile?` Manual file ${manualFile} remains loaded; review it explicitly against this radio.`:'');
}
// A catalog entry or inspected ZIP selects only the wire protocol. It does
// not identify the USB port, confirm its bootloader, or authorize a reset.
function selectedNrfFirmware(){
  if(state.pkg)return state.pkg.architecture==='nrf52';
  const value=$('artifact').value;
  return /^(?:0|[1-9]\d*)$/.test(value)&&state.items[Number(value)]?.architecture==='nrf52';
}
function currentManualNrfDfu(){
  const evidence=state.nrfManualDfu;
  return !!evidence&&!!state.port&&state.port===evidence.port&&state.generation===evidence.generation&&state.pkg===evidence.pkg&&state.pkg?.sha256===evidence.sha256&&state.installMode===evidence.installMode&&selectedHardware()===evidence.hardware;
}
function currentNrfLastAttempt(){const attempt=state.nrfLastAttempt;return !!attempt&&state.port===attempt.port&&state.generation===attempt.generation&&state.pkg===attempt.pkg&&state.pkg?.sha256===attempt.sha256;}
function currentAcknowledgedNrfDfu(){return (!state.device?.architecture||state.device.architecture==='nrf52')&&nrfDfuEvidenceCurrent({evidence:state.nrfDfuEvidence,port:state.port,generation:state.generation,pkg:state.pkg});}
function updateConnectionChoice(){
  let result=chooseConnection({usbInfo:state.port?.getInfo()||{},device:state.device,alreadyBootloader:$('already-bootloader').checked||currentManualNrfDfu(),handoff:state.handoff,packageArchitecture:state.pkg?.architecture,nrfDfuEvidence:state.nrfDfuEvidence,port:state.port,generation:state.generation,pkg:state.pkg});
  if(result.mode!=='nrf52'&&result.source!=='conflict'&&state.port&&selectedNrfFirmware()&&(!state.device?.architecture||state.device.architecture==='nrf52'))result={mode:'nrf52',alreadyBootloader:false,source:'selected-nrf-firmware',reason:'The selected firmware uses nRF52 serial DFU. The USB port mode and physical board are not yet verified.'};
  if($('transport-mode').value==='auto'&&!selectedNrfFirmware()&&state.connectionTrial?.failed&&state.connectionTrial.port===state.port&&state.connectionTrial.generation===state.generation&&!state.handoff&&!$('already-bootloader').checked)result={mode:null,alreadyBootloader:false,source:'trial-failed',reason:'Automatic connection verification stopped. Choose the bootloader connection manually; no further reset will be tried automatically.'};
  state.connection=result;$('connection-summary').textContent=$('transport-mode').value==='auto'?canTryConnectionFallback()?`Automatic connection: ${result.mode?'provisional '+result.mode+' hint; ':''}test the qualified USB methods during preparation, after backup. A real ROM response is required; the map alone is not connection verification. No firmware is written during these connection checks.`:`Automatic connection: ${result.mode||'needs a manual choice'}. ${result.reason}`:'Manual connection override selected.';
  return result;
}
function canTryConnectionFallback(){
  const architecture=state.pkg?.architecture||($('artifact').value!==''?state.items[Number($('artifact').value)]?.architecture:null);
  if(!state.port||architecture!=='esp32'||$('transport-mode').value!=='auto'||$('already-bootloader').checked||state.handoff||state.esp||state.plan||state.migration||state.migrationApproval||state.recovery||state.espRecovery||state.verification)return false;
  if(!['303a:1001','303a:0002','2886:0059'].includes(portId(state.port))||state.device?.architecture==='nrf52')return false;
  const choice=chooseConnection({usbInfo:state.port.getInfo(),device:state.device});
  if(choice.source==='application-report'||choice.source==='conflict'||choice.mode&&!['usb_reset','tinyusb'].includes(choice.mode))return false;
  return !(state.connectionTrial?.port===state.port&&state.connectionTrial.generation===state.generation);
}
function connectionMode({allowFallback=false}={}){
  if($('transport-mode').value!=='auto')return $('transport-mode').value;
  const result=updateConnectionChoice();if(allowFallback&&canTryConnectionFallback())return 'auto_probe';if(!result.mode){revealPanel('connection-options');fail(result.reason);}return result.mode;
}
function matchInstalledRecovery(installedIdentity='') {
  state.recoveryDetectionRequested=true;
  const result=detectRecoveryProfile({profiles:state.recoveryCatalog?.profiles||[],tag:state.recoveryCatalog?.tag||'',installedIdentity,usbInfo:state.port?.getInfo()||{}});
  state.recoveryManual=false;$('recovery-profile').value=result.profile||'';
  $('recovery-detection').textContent=result.profile?`Selected R_${result.profile} from ${result.source==='usb'?'a unique reviewed USB ID':'the supplied installed identity'}. This is an installed-bootloader hint, NOT proof of the physical board or bootloader version. Review it before loading.`:`${result.reason}${result.candidates.length?' Candidates: '+result.candidates.join(', ')+'.':''}`;
  controls();return result;
}
async function detectSelectedBoard() {
  if(!state.port)fail('Choose a USB port first.');
  if(state.migration||state.recovery||state.espRecovery)fail('Finish the pending write or migration before board detection.');
  discardEarlyUsbBackup();
  const preserveInstallMode=installModeLocked()||continuingDeviceFlow();
  if(dfuIds.has(portId(state.port))||$('already-bootloader').checked){
    state.applicationProbeFailed=false;
    state.loaderDetection=null;
    state.dfuSummary=null;
    selectDetectedBoard();matchInstalledRecovery($('installed-identity').value.trim());
    const usb=portId(state.port);
    if($('auto-detect-board').checked&&supportsProfileQuery(usb)&&!preserveInstallMode&&!state.pkg&&!state.plan&&!state.backupApplicationRequest&&!state.nrfPrepareResume&&!state.bootloaderBackup){
      const port=state.port,generation=state.generation;
      const assertCurrent=()=>{
        if(port!==state.port||generation!==state.generation||portId(port)!==usb)fail('USB device changed during bootloader detection. Select the device again.');
      };
      notice('Checking the installed OTAFIX bootloader over USB…');
      let report;
      try{report=await readUsbLoader(port,assertCurrent);}catch{/* An optional query can fail on older loaders. */}
      assertCurrent();
      if(report){
        rememberLoader('USB',reportedLoader(report,usb));
        if(report.info?.profile){
          const detail=reportDfuRecovery(report);
          log('USB DFU · '+detail);
          const guidance=recoverySummary(report.info);
          notice(guidance);progress(0,guidance);
          return;
        }
        notice('USB DFU detected. Choose the physical hardware separately for application firmware.');return;
      }
    }
    notice(catalogArchitecture()==='nrf52'?'nRF52 DFU mode detected. Choose the exact Hardware below or read INFO_UF2.TXT if available. No firmware was written.':'Bootloader hints checked without sending DFU or application commands. Choose the exact Hardware below.');return;
  }
  const port=state.port,generation=state.generation;clearBootloaderInfoEvidence();state.applicationProbeFailed=false;state.device=null;state.boardDetected=false;state.backupApproved=null;
  notice('Reading the node’s USB identity. Keep the radio connected. No reset or firmware write is sent.');
  try {
    await linkOperation(async link=>{
      const device=await readApplication(link);
      await checkConnectedRadioClock(link,device);
    },{onOpenRetry:(attempt,total)=>notice(`USB port didn’t open. Retrying the selected port (${attempt} of ${total})…`)});
  }
  catch(error){
    if(state.port===port&&state.generation===generation){
      state.applicationProbeFailed=error?.code==='APPLICATION_UNIDENTIFIED';
      if(error?.code==='APPLICATION_UNIDENTIFIED'&&error.usbSerialAvailable===true){
        $('device-name').textContent=`USB connected · ${portId(port)}`;$('port-status').textContent='Application unknown';
        const nrfApplication=nrfApplicationUsbIds.includes(portId(port));
        $('device-meta').textContent=nrfApplication&&navigator.bluetooth?.requestDevice
          ?'USB is connected. If the radio is running Bluetooth Companion, use Connect via Bluetooth to identify it, then keep USB connected for flashing. You can also choose the exact hardware manually.'
          :'The USB serial port opened, but the running firmware was not identified. Standalone firmware such as Ripple Ultra may not expose the supported USB API. Choose the exact hardware manually; no board or firmware was guessed.';
        if(nrfApplication)state.nrfDfuPortRequired=port;
      }
      if($('auto-detect-board').checked)resetAutomaticBoardSelection(error?.usbSerialAvailable===true?'USB serial is available, but the application is unidentified. Choose the exact hardware manually; no previous board or firmware selection was reused.':'The selected USB device could not be identified. Choose hardware manually or detect again; no previous board selection was reused.');
      else updateFirmwareSelectionSummary({reason:'The selected USB device could not be identified. Review the manual firmware target before writing.'});
      updateConnectionChoice();
    }
    throw error;
  }
  if(state.port!==port||state.generation!==generation){state.device=null;fail('Selected port changed or disconnected during detection. Re-select and detect again.');}
  const automaticMode=isMeshtastic()?'install':installModeSource?.kind==='meshtastic'?'update':null;
  if(automaticMode&&installModeSource?.kind!=='manual'&&!preserveInstallMode&&!installModeLocked()&&!continuingDeviceFlow()){
    const device=state.device;
    await setInstallMode(automaticMode,{automatic:true});
    if(state.port!==port||state.device!==device){state.device=null;fail('Selected port changed or disconnected while selecting the installation mode. Re-select and detect again.');}
  }
  state.boardDetected=true;selectDetectedBoard();notice(isMeshtastic()?'Meshtastic detected. Export your settings before installing MeshCore.':'');
  return state.device;
}
function sameUsbSelection(record){
  return record && record.port===state.port && record.generation===state.generation;
}
function currentUf2Check(){
  const check=state.uf2Check;
  return sameUsbSelection(check)&&check.bluetooth===state.bluetooth&&check.pkg===state.pkg ? check : null;
}
function currentImageBlocked(){
  return !!(state.port&&state.blockedDfuPort===state.port) ||
    ['erase','staged','invalid'].includes(currentUf2Check()?.result?.kind) ||
    !!(state.port&&sameUsbSelection(state.dfuSummary)&&state.dfuSummary.blockStart);
}
function cacheDfuSummary(report,source){
  const {info}=report;
  if(source==='USB'&&state.port){
    if(info.version>=dfuProfileVersion)state.profileDfuPort=state.port;
    // 2.4.16 can rule out an application even though it cannot identify
    // an eraser. Never ask to quit DFU for a backup it cannot provide.
    if((info.idle&&Array.isArray(info.available)&&!info.available.includes('current'))||
       (info.image&&(!info.image.valid||info.image.kind!=='application')))state.blockedDfuPort=state.port;
  }
  state.dfuSummary={port:state.port,generation:state.generation,source,
    blockStart:info.image && (!info.image.valid || info.image.kind!=='application'),
    text:[info.text,info.profile?.text,info.image?.text].filter(Boolean).join(' · ')+
      (report.failure&&report.diagnostics?'\nLast DFU error · '+report.diagnostics:'')};
}
function radioCheckTarget(){
  const {port,generation,radioFailure}=state;
  const bluetooth=!port&&state.bluetooth?.link.connected?state.bluetooth:null;
  const failure=!bluetooth&&radioFailure&&(!port||radioFailure.port===port)?radioFailure:null;
  const dfu=!bluetooth&&sameUsbSelection(state.dfuSummary)?state.dfuSummary:null;
  return {port,generation,bluetooth,failure,dfu,uf2:currentUf2Check()?.result};
}
function radioCheckCurrent(target){
  const current=radioCheckTarget();
  return target.port===current.port&&target.generation===current.generation&&target.bluetooth===current.bluetooth&&target.failure===current.failure&&target.dfu===current.dfu&&target.uf2===current.uf2;
}
function syncRadioCheck(){
  const {port,bluetooth,failure,dfu}=radioCheckTarget();
  const check=currentUf2Check(), display=$('current-uf2-result');
  if(!check)state.uf2Check=null;
  const usbDfu=port?dfuIds.has(portId(port)):dfu?.source==='USB';
  $('check-uf2-link').hidden=!usbDfu||state.busy||!!state.flashProgress;
  display.hidden=!check;
  display.textContent=check?.result?.text||check?.error||(check?'Reading CURRENT.UF2…':'');
  display.classList.toggle('error',!!check?.error||currentImageBlocked()||check?.result?.matches===false);
  if(state.radioReport&&!radioCheckCurrent(state.radioReport)){
    state.radioReport=null;
    $('radio-report-text').value='';
    $('radio-check-status').textContent='';
  }
  $('radio-report-result').hidden=!state.radioReport;
  $('check-radio').disabled=state.busy||!(port||bluetooth||failure||dfu);
  $('copy-radio-report').disabled=state.busy||!state.radioReport;
}
function radioReportVersion(value){
  // Keep the version token only. Build messages, device names, and arbitrary
  // command output are not support-report fields.
  if(typeof value!=='string'||value.length>256||/[^\x20-\x7e]/.test(value))return null;
  return /^(?:(?:MeshCore|Companion|Meshtastic) +)?(v?\d{1,4}(?:\.\d{1,4}){1,3}(?:[-+_][A-Za-z0-9]+(?:[._+-][A-Za-z0-9]+)*)?|OTAFIX\d{1,4}(?:\.\d{1,4}){1,3}|(?:BL|TEST|R)_0x[0-9A-Fa-f]{8})(?:$| +\()/i.exec(value.trim())?.[1]||null;
}
async function checkRadio({fileOnly=false}={}){
  const target=radioCheckTarget(),{port,bluetooth,failure}=target;
  let failedStep=failure?.stage;
  const id=portId(port),usb=/^[a-f0-9]{4}:[a-f0-9]{4}$/.test(id)?` (${id})`:'';
  const info=port&&state.bootloaderInfo?.port===port&&state.bootloaderInfo.generation===target.generation?state.bootloaderInfo.info:null;
  const dfu=port&&(dfuIds.has(id)||currentManualNrfDfu()||currentAcknowledgedNrfDfu());
  const rom=port&&($('already-bootloader').checked||$('transport-mode').value==='no_reset');
  const pending=state.esp||state.plan?.written||state.handoff||state.migration||state.recovery||state.espRecovery||state.migrationApproval;
  let device=bluetooth?.device||null,mode=bluetooth?'Application detected':port?'Application unidentified':'Disconnected';
  $('radio-check-status').textContent='Checking radio...';
  if(dfu||rom)mode=dfu?'DFU port':'ROM/DFU selected';
  else if(info)mode='USB mode unverified';
  else if(port&&pending)mode='USB workflow pending';
  else if(port&&!fileOnly){
    const link=new SerialLink(port);
    let opened=false;
    try{
      await link.open(115200,{application:true});opened=true;
      if(radioCheckCurrent(target))device=await readApplication(link,{reportOnly:true});
      if(device)mode='Application detected';
    }catch{
      failedStep||=opened?'Application identification':'USB connection';
      if(!opened)mode='USB port could not be opened';
    }finally{if(opened)await link.close();}
  }
  if(!radioCheckCurrent(target)){
    $('radio-check-status').textContent='The connection changed. Select the radio and check again.';
    return;
  }
  const board=device?applicationBoard(device)
    :info?detectBootloaderBoard({items:state.items,info,usbInfo:port.getInfo()}):null;
  const hardware=board?.hardware||(isMeshtastic(device)&&Number.isSafeInteger(device.meshtasticHardware)?`Meshtastic hardware ${device.meshtasticHardware}`:null);
  const version=radioReportVersion(device?.version)||radioReportVersion(device?.shortVersion);
  const family=device?(isMeshtastic(device)?'Meshtastic':'MeshCore'):null;
  const report=[
    'MeshFirmware radio support report',
    ...(!port&&!bluetooth&&!target.dfu&&target.uf2?[]:[
      `Connection: ${port?'USB serial'+usb:bluetooth?'Bluetooth':target.dfu?target.dfu.source+' DFU snapshot':'Unavailable'}`,
      `Radio state: ${mode}`,
      ...(!target.dfu||hardware?[`${info?'Board hint (INFO_UF2.TXT)':'Board'}: ${hardware||'Unknown'}`]:[]),
      ...(!target.dfu?[
        `Firmware: ${family?`${family} ${version||'(version unavailable)'}`:'Unknown'}`,
        `Bootloader${info?' (INFO_UF2.TXT)':''}: ${radioReportVersion(info?.version||device?.bootloaderVersion)||'Unknown'}`
      ]:[]),
      ...(!target.dfu||failedStep?[`Last failed step: ${failedStep||'None recorded'}`]:[]),
    ]),
    ...(target.dfu?[target.dfu.source+' DFU · '+target.dfu.text]:[]),
    ...(target.uf2?[
      `Selected CURRENT.UF2 (${target.uf2.fileSize} bytes) · ${target.uf2.text}`,
      ...(target.uf2.hash?[`Payload (${target.uf2.size} bytes) · SHA-256 ${target.uf2.hash}`]:[]),
    ]:[]),
  ].join('\n');
  state.radioReport=target;
  $('radio-report-text').value=report;
  $('radio-check-status').textContent=!port&&target.dfu?'Disconnected. Last DFU report ready to copy.':'Support report ready.';
}
// Only clear suggestions made by a DFU read. Invalidating a firmware plan
// here would advance the USB generation and schedule another automatic read.
function clearDfuPreset() {
  const preset = state.dfuPreset;
  state.dfuPreset = null;
  if (state.dfuSuggestedRecovery && $('recovery-profile').value === state.dfuSuggestedRecovery &&
      !state.recoveryManual && !$('installed-identity').value.trim()) {
    $('recovery-profile').value = '';
    $('recovery-detection').textContent = '';
  }
  state.dfuSuggestedRecovery = null;
  if (!preset || state.pkg || state.plan || continuingDeviceFlow() ||
      state.manualSelections.hardware || state.manualSelections.role || state.manualSelections.version ||
      preset.hardware !== $('hardware').value || preset.artifact !== $('artifact').value) return;
  for (const id of ['hardware','role','version']) $(id).value = '';
  filterCatalog('provider');
  updateFirmwareSelectionSummary();
}

function reportDfuRecovery(report, bluetooth = false) {
  if(report.info&&(!bluetooth||(!state.port&&!state.bluetooth)))cacheDfuSummary(report,bluetooth?'Bluetooth':'USB');
  const profile = report.info?.profile;
  const match = resolveDfuProfile(profile, state.bootloaderCatalog?.manifest, state.recoveryCatalog, state.items);
  // A separate Bluetooth chooser never supplies evidence for a selected USB port.
  const canSelect = $('auto-detect-board').checked && (!bluetooth || !state.port) &&
    !state.bluetooth?.link.connected && !state.device && !continuingDeviceFlow() && !state.pkg &&
    !state.wirelessDraft && !state.plan && !state.recoveryManual && !$('installed-identity').value.trim();
  if (canSelect) {
    $('recovery-profile').value = '';
    $('recovery-detection').textContent = '';
    state.dfuSuggestedRecovery = null;
    if (!match?.compatible || profile.recovery || match.hardware !== state.dfuPreset?.hardware) clearDfuPreset();
  }
  if (!profile) return [report.info?.text, report.diagnostics].filter(Boolean).join('. ');
  const lines = [report.info.text, match?.id, profile.text, report.info.image?.text];
  if (report.failure) lines.push('Last DFU error · ' + report.diagnostics);
  if (!match?.compatible) lines.push('No exact catalog match. Check the installed bootloader and SoftDevice.');
  else if (canSelect && !profile.recovery) {
    if (match.recovery && !report.info.signed) {
      state.dfuSuggestedRecovery = match.recovery;
      $('recovery-profile').value = match.recovery;
      $('recovery-detection').textContent = 'Matched the installed DFU profile. Confirm the physical board before writing.';
    }
    if (match.hardware && !state.manualSelections.hardware &&
        !state.manualSelections.role && !state.manualSelections.version &&
        !$('hardware').value && !$('artifact').value && $('provider').value !== 'Custom' &&
        [...$('hardware').options].some(option => option.value === match.hardware)) {
      $('hardware').value = match.hardware;
      filterCatalog('hardware');
      applyAutomaticSelections(null, {detectedHardware:match.hardware});
      if ($('hardware').value === match.hardware) {
        state.dfuPreset = {hardware:match.hardware, artifact:$('artifact').value};
        lines.push('Selected ' + match.hardware + ' from the installed bootloader. Check the physical board.');
      }
    }
  }
  return lines.filter(Boolean).join(' · ');
}

function recoverySummary(info) {
  if (!info) return 'No detailed status available.';
  if (info.profile?.cancel) return 'Update interrupted before erase. Restart to use the existing firmware.';
  if (info.low) return 'Connect power before updating.';
  if (info.profile?.recovery) return 'Temporary recovery loader. Check the board before installing its normal bootloader.';
  if (!info.idle && info.profile?.interrupted) return 'Update interrupted. Keep power connected and retry with the same firmware.';
  if (!info.idle) return 'Update in progress. Keep the radio powered.';
  if (info.profile?.insufficientSpace) return 'The last update did not fit. Use Update with an application-only build up to '+info.capacity+' bytes. Do not erase again.';
  if (info.image?.kind==='erase') return 'Factory erase utility found. Choose Update with an application-only build. Do not erase again.';
  if (info.image?.kind==='staged') return 'The previous bootloader update is still pending. Check the DFU diagnostics before retrying.';
  if (info.image && !info.image.valid && info.image.size) return info.image.text;
  if (!info.available.length) {
    // A legacy handoff can leave a rejected profile result with a zero
    // failure counter. Neither proves the loader itself needs reinstalling.
    const reason = info.profile?.imageRejected ? 'Image rejected. ' : '';
    return reason+'No bootable application. Choose Update with a matching application-only build. Skip factory erase.';
  }
  if (!info.available.includes('current')) return 'Choose a saved slot to restore firmware.';
  if (info.bootLoop) return 'Repeated startup failures. Choose working firmware for this board.';
  if (info.image?.valid) return info.image.text;
  return [info.profile?.lastUpdate,'After a factory erase, use Update to install the application. Starting the current image may run the eraser again.'].filter(Boolean).join('. ');
}

// An older loader reports a valid vector and CRC for the factory eraser too.
// USB product IDs and the most recent transport cannot identify its payload.
function confirmDfuImageStart(){
  return confirm('Start the installed image?','DFU cannot identify this image.',
    'If you ran a factory erase, cancel and install the application with Update. Starting the eraser again can delete settings.','START IMAGE');
}

function showSavedBootOptions(details, info) {
  const saved = info?.available.some(slot => slot === 'A' || slot === 'B');
  $(details.id + '-label').textContent = saved ? 'Saved firmware & details' : 'Details';
  details.open = !!saved && !info.available.includes('current');
}

function clearBluetoothRecovery() {
  if(!state.port||state.dfuSummary?.source==='Bluetooth')state.dfuSummary=null;
  showBluetoothBootOptions();
  $('ble-dfu-info').textContent = '';
  $('dfu-diagnostics-status').textContent = '';
}

function showBluetoothBootOptions(device, info) {
  const details = $('ble-dfu-details'), check = $('read-dfu-diagnostics');
  details.hidden = !device;
  if (device) {
    showSavedBootOptions(details, info);
    if (info?.available.length || info?.profile?.cancel) details.append(check);
    else details.before(check);
    check.textContent = 'Check again';
  } else {
    if (check.parentElement === details) details.before(check);
    check.textContent = 'Check Bluetooth radio';
  }
  for (const slot of ['current', 'A', 'B', 'cancel']) {
    const button = $('ble-boot-' + slot);
    button.hidden = slot === 'cancel' ? !info?.profile?.cancel : !info?.available.includes(slot) ||
      (slot==='current' && !!info.image && info.image.kind!=='application');
    button.onclick = button.hidden ? null : () => operation(async () => {
      if(slot==='current'&&!await confirmDfuImageStart())return;
      const result = $('dfu-diagnostics-status');
      showBluetoothBootOptions();
      result.textContent = 'Checking ' + (device.name || 'the bootloader') + '…';
      try {
        await bootBluetoothApplication(device, slot, info);
        result.textContent = slot === 'cancel'
          ? 'Cancellation accepted. Reconnect to check startup.'
          : 'Start request accepted. Keep power connected and reconnect to check startup.';
      } catch (error) {
        result.textContent = error.message || 'Start unconfirmed. Read diagnostics again.';
      }
    }, {scrollNextStep:false, resumeWorkflow:false});
  }
}

for (const mode of ['secure','legacy']) {
  $('request-'+mode+'-dfu').onclick=()=>operation(async()=>{
    const result=$('dfu-mode-status');
    const label=mode==='secure'?'Secure DFU':'Legacy DFU';
    let device;
    result.textContent='Choose the Bluetooth bootloader.';
    try {
      device=await chooseDfuModeDevice();
      clearBluetoothRecovery();
      result.textContent='Checking '+(device.name||'the bootloader')+'...';
      const changed=await requestDfuMode(device,mode);
      const next=mode==='secure'?'Select the bootloader again in the flasher.':'Select the bootloader in the Nordic app.';
      result.textContent=(changed?label+' request accepted. Wait for the radio to reappear. ':label+' is already available. ')+next;
    } catch(error) {
      result.textContent=!device&&error?.name==='NotFoundError'
        ?'No bootloader selected. Disconnect other apps and try again.'
        :error?.message||'Could not confirm the mode change. Reconnect and check the radio.';
    }
  },{scrollNextStep:false,resumeWorkflow:false});
}

$('read-dfu-diagnostics').onclick=()=>operation(async()=>{
  clearBluetoothRecovery();
  const result=$('dfu-diagnostics-status');
  let device;
  try {
    device=await chooseSecureDfuDevice(navigator.bluetooth);
    result.textContent='Reading diagnostics…';
    const report = await readDfuRecovery(device);
    const detail = reportDfuRecovery(report, true);
    $('ble-dfu-info').textContent = detail;
    result.textContent = [device.name, report.info ? recoverySummary(report.info) : detail].filter(Boolean).join(' · ');
    showBluetoothBootOptions(device, report.info);
    log('DFU diagnostics · ' + detail);
  } catch(error) {
    if (device && !state.port) clearDfuPreset();
    result.textContent=!device&&error?.name==='NotFoundError'
      ?'No bootloader selected. Disconnect the radio from other apps and try again.'
      :error?.message||'Could not read diagnostics. Reconnect and try again.';
  }
},{scrollNextStep:false,resumeWorkflow:false});

$('read-current-uf2').onclick=()=>{if(!state.busy)$('current-uf2-file').click();};
$('current-uf2-file').onchange=async()=>{
  const input=$('current-uf2-file'),file=input.files[0];
  input.value='';
  if(!file||state.busy)return;
  // Keep this separate from application selection, ZIP preparation and USB
  // actions. The chosen file may be from a different radio, or an old copy.
  const check={port:state.port,generation:state.generation,bluetooth:state.bluetooth,pkg:state.pkg};
  state.uf2Check=check;
  syncRadioCheck();
  try { check.result=await readCurrentUf2(file,check.pkg); }
  catch(error){ check.error=error.message; }
  if(currentUf2Check()!==check)return;
  if(check.result){
    // A different firmware choice clears the byte comparison. It does not
    // make it safe to start an eraser on the still-connected USB radio.
    if(check.port&&currentImageBlocked())state.blockedDfuPort=check.port;
    await checkRadio({fileOnly:true});
    if(currentUf2Check()!==check)return;
  }
  syncRadioCheck();
  syncDfuBootButtons(canRequestDfuBoot()&&currentDfuBootProbe()?.capabilities);
  $('quit-backup-dfu').hidden=!canQuitDfuForBackup();
};
$('check-radio').onclick=()=>operation(checkRadio,{scrollNextStep:false,resumeWorkflow:false});
$('copy-radio-report').onclick=async()=>{
  const report=state.radioReport,field=$('radio-report-text'),status=$('radio-check-status');
  if(state.busy||!report||!radioCheckCurrent(report))return;
  const current=()=>state.radioReport===report&&radioCheckCurrent(report);
  try{
    await navigator.clipboard.writeText(field.value);
    if(current())status.textContent='Support report copied.';
  }catch{
    if(!current())return;
    field.focus();field.select();status.textContent='Select and copy the support report manually.';
  }
};
function clearBackupJson(){
  discardEarlyUsbBackup();
  state.backupTextGeneration++;
  for(const prefix of ['backup','question-backup']){$(`${prefix}-json`).value='';$(`${prefix}-json-view`).hidden=true;$(`${prefix}-json-status`).textContent='';}
  $('question-backup-summary').textContent='';$('question-backup-summary').hidden=true;
  if(state.backup)delete state.backup.json;
}
async function copyBackupJson(prefix){
  const field=$(`${prefix}-json`),status=$(`${prefix}-json-status`),value=field.value,generation=state.backupTextGeneration;
  if(!value){status.textContent='No backup JSON is available to copy.';return;}
  if(!navigator.clipboard?.writeText){field.focus?.();field.select?.();status.textContent='Clipboard access is unavailable. Select the JSON and copy it manually.';return;}
  try{await navigator.clipboard.writeText(value);if(generation===state.backupTextGeneration&&field.value===value)status.textContent='Copied. Keep it private.';}
  catch{if(generation!==state.backupTextGeneration||field.value!==value)return;field.focus?.();field.select?.();status.textContent='Clipboard permission was not granted. Select the JSON and copy it manually.';}
}
for(const prefix of ['backup','question-backup']){
  $(`copy-${prefix}-json`).onclick=()=>copyBackupJson(prefix);
}
$('clear-backup-json').onclick=()=>{clearBackupJson();notice('Backup JSON boxes cleared. Existing downloaded files and your clipboard were not changed.');};
const backupApplicationRebootAdvice='Use Quit DFU & back up only if a working application is installed. If you ran a factory erase, choose Update and install the matching application instead. The flasher will reconnect to the previously identified application port or ask you to choose it.';
const blockedBackupAdvice='The installed image cannot be used for backup. Do not restart an erase utility. Choose Update and install the matching application.';
function requireBackupReconnectAllowed(){
  if(state.migrationApproval||state.migration||state.recovery||state.espRecovery||state.verification||state.plan?.written||state.esp||state.flashProgress)throw Object.assign(new Error('Finish the pending write, recovery, migration or verification before returning to the application for backup. Do not reboot an active operation.'),{backupReconnectBlocked:true});
}
function recoverableBackupConnectionError(error){return !error.backupReconnectStale&&!error.backupReconnectBlocked&&!/permission|denied|not.?allowed|security|\b(?:EACCES|EPERM)\b/i.test(`${error.name} ${error.message}`);}
function showBackupApplicationHelp(reason){
  const previous=state.backupApplicationRequest;
  const key=state.backupApplicationRequest?.expectedPublicKey||state.knownApplicationPort?.publicKey;
  const expectedPublicKey=/^[a-f0-9]{64}$/i.test(key||'')?key:null;
  state.backupApplicationRequest=previous?.expectedPublicKey===expectedPublicKey?previous:{expectedPublicKey};
  $('backup-application-status').textContent=currentImageBlocked()?blockedBackupAdvice:backupApplicationRebootAdvice;
  $('backup-application-help').hidden=false;
  log(`Application backup connection: ${reason}`);
  notice(currentImageBlocked()?blockedBackupAdvice:'Backup needs the running application. Choose its application port.');
}
function backupApplicationRequired(){
  const detail=currentImageBlocked()?blockedBackupAdvice:state.backupApplicationRequest?.quitAttempted?'Application startup requested. Waiting for the same radio’s application port.':'Backup is unavailable in DFU/ROM. Choose the radio’s running application USB port.';
  return Object.assign(new Error(detail+' No firmware was written by this attempt.'),{backupApplicationRequired:true});
}
async function readBackupApplicationPort(port,{expectedPublicKey=null}={}){
  requireBackupReconnectAllowed();
  if(!port||dfuIds.has(portId(port))||(port===state.port&&(currentManualNrfDfu()||currentAcknowledgedNrfDfu())))fail('That is still a DFU port. Restart the radio and choose its application USB port for backup.');
  const originalPort=state.port,generation=state.generation,pkg=state.pkg,request=state.backupApplicationRequest,known=state.knownApplicationPort,wasAvailable=known?.available;
  const assertCurrent=()=>{if(state.port!==originalPort||state.generation!==generation||state.pkg!==pkg||state.backupApplicationRequest!==request||state.knownApplicationPort!==known||known?.port===port&&wasAvailable!==false&&known.available===false)throw Object.assign(new Error('The selected radio or firmware changed or disconnected while checking application mode. Choose the application port again.'),{backupReconnectStale:true});requireBackupReconnectAllowed();};
  const link=new SerialLink(port);let opened=false,device;
  try{
    try{
      await link.open(115200,{application:true});opened=true;assertCurrent();
      // Read only MeshCore identity, not a DFU command or a search through all
      // granted ports. A previously known public identity must match afresh.
      const detection=applicationDetectionProgress(assertCurrent);
      try{detection.onProgress({stage:link.startupEvidence?.observedRomBoot?'startup':'meshcore'});device=await detectApplication(link,{meshCoreOnly:true,meshCoreTimeoutMs:1000,assertCurrent,onProgress:detection.onProgress});}
      finally{detection.finish(!!device);}
      assertCurrent();
      if(!['companion','common-cli'].includes(device?.role)||!/^[a-f0-9]{64}$/i.test(device?.publicKey||''))fail('A running MeshCore application did not answer.');
      if(expectedPublicKey&&device.publicKey.toLowerCase()!==expectedPublicKey.toLowerCase())fail('This application belongs to a different radio. Its settings were not backed up.');
    }finally{if(opened)await link.close();}
  }catch(error){assertCurrent();throw error;}
  assertCurrent();
  const board=applicationBoard(device),architectures=new Set(state.items.filter(item=>item.hardware===board.hardware).map(item=>item.architecture));
  if(architectures.size===1)device.architecture=[...architectures][0];
  device.usbMode=null;device.usbModeStatus='unavailable';device.bootloaderVersion=null;
  state.port=port;state.generation++;state.device=device;state.portLabelEvidence={port,device};
  state.knownApplicationPort={port,publicKey:device.publicKey,available:true};state.autoVerifyAttempt=null;
  state.backupApplicationRequest=null;state.handoff=false;state.plan=null;state.backupApproved=null;state.bootloaderInfo=null;state.nrfSoftDeviceInfo=null;state.applicationProbeFailed=false;state.boardDetected=false;
  state.nrfPrepareResume=null;
  if(!expectedPublicKey){
    // An explicit chooser grants access, not proof that this is the old radio.
    // A first DFU connection has no public key to bind a preselected ZIP to.
    const provider=state.manualSelections.provider;
    invalidateFirmwareSelection();state.detectedHardware=null;state.manualSelections=provider?{provider}:{};
    resetAutomaticBoardSelection('Application selected for backup. Previous firmware choices were cleared because the DFU radio’s identity could not be compared. Choose firmware again before flashing.');
  }
  $('already-bootloader').checked=false;$('transport-mode').value='auto';state.transportModePort=port;
  $('port-status').textContent='Application port';$('device-name').textContent=device.name||device.model||'MeshCore';$('device-meta').textContent=meshCoreDeviceSummary(device);
  $('backup-application-help').hidden=true;updateConnectionChoice();
  notice('MeshCore application connected. Settings can now be backed up without a reset or firmware write.');
  return true;
}
async function tryBackupApplication({restartDfu=false}={}){
  requireBackupReconnectAllowed();
  const known=state.knownApplicationPort;
  if(!known||known.available===false||!/^[a-f0-9]{64}$/i.test(known.publicKey||'')||dfuIds.has(portId(known.port))||(known.port===state.port&&(currentManualNrfDfu()||currentAcknowledgedNrfDfu()))){
    showBackupApplicationHelp('There is no available, previously identified application connection to reuse.');
    if(restartDfu&&canQuitDfuForBackup())await quitDfuForBackup();
    return false;
  }
  progress(0,'Checking the previously authorized application connection for backup…');
  try{return await readBackupApplicationPort(known.port,{expectedPublicKey:known.publicKey});}
  catch(error){if(!recoverableBackupConnectionError(error))throw error;showBackupApplicationHelp(`The application connection could not be reused: ${error.message}`);}
  if(restartDfu&&canQuitDfuForBackup())await quitDfuForBackup();
  return false;
}
function canQuitDfuForBackup(){
  if(currentImageBlocked())return false;
  if(!state.backupApplicationRequest||state.backupApplicationRequest.quitAttempted||!state.port||!dfuIds.has(portId(state.port))||currentNrfLastAttempt()||state.nrfDfuHelpVisible)return false;
  try{requireBackupReconnectAllowed();return true;}catch{return false;}
}
async function quitDfuForBackup(){
  requireBackupReconnectAllowed();
  if(!canQuitDfuForBackup())fail('Quit DFU is unavailable. Finish any pending transfer or recovery before restarting the radio.');
  const port=state.port,generation=state.generation,pkg=state.pkg,request=state.backupApplicationRequest;
  const assertCurrent=()=>{
    const selected=state.port===port&&state.generation===generation;
    const disconnected=request.quitDisconnected&&state.port===null&&state.generation===generation+1;
    if((!selected&&!disconnected)||state.pkg!==pkg||state.backupApplicationRequest!==request)throw Object.assign(new Error('The radio or firmware changed while requesting application startup. No second request was sent.'),{backupReconnectStale:true});
    requireBackupReconnectAllowed();
  };
  if(!await confirmDfuImageStart())return;
  assertCurrent();
  if(!canQuitDfuForBackup())fail('Application startup is no longer available. No command was sent.');
  request.quitAttempted=true;request.quitPort=port;
  state.backupApproved=null;state.plan=null;state.nrfPrepareResume=null;
  const link=new SerialLink(port);let opened=false,writeAttempted=false;
  try{
    await link.open(115200);opened=true;assertCurrent();
    writeAttempted=true;await bootNrfApplication(link);
  }catch(error){
    assertCurrent();
    if(!writeAttempted||!recoverableBackupConnectionError(error)||!/disconnect|network|device.*lost|not.*open/i.test(`${error.name} ${error.message}`))throw error;
    log('Application-start request may have reached the bootloader before USB disconnected. No second request was sent.');
  }finally{if(opened)await link.close();}
  assertCurrent();
  $('backup-application-status').textContent='Application startup requested. Keep the radio powered. The flasher will check its previously identified application port and take a fresh backup when it returns. If a new interface needs permission, choose its application USB port. Older bootloaders may not support this command.';
  notice('Quit DFU requested; application startup and backup are still pending. No firmware was written.');
}
function requestAutomaticBackupReconnect(){
  const request=state.backupApplicationRequest,known=state.knownApplicationPort;
  if(state.busy||!request||request.reconnectAttempted||!known?.available||request.reconnectPort!==known.port)return false;
  // A connect event is eligible only for the exact application object and
  // public key already read in this tab. Shared USB IDs cannot identify it.
  if(!/^[a-f0-9]{64}$/i.test(request.expectedPublicKey||'')||request.expectedPublicKey!==known.publicKey||dfuIds.has(portId(known.port)))return false;
  try{requireBackupReconnectAllowed();}catch{return false;}
  request.reconnectAttempted=true;
  void operation(async()=>{
    if(state.backupApplicationRequest!==request||state.knownApplicationPort!==known||!known.available)return;
    progress(0,'Application port returned. Checking the radio before a fresh backup…');
    await readBackupApplicationPort(known.port,{expectedPublicKey:request.expectedPublicKey});
    await captureBackup();
  },{resumeWorkflow:false});
  return true;
}
function saveRippleBackup(payload) {
  const archive=sealBackup(payload);verifyBackup(archive);
  const filename=`ripple.config_backup.${new Date().toISOString().replace(/[:.]/g,'-')}.json`;
  const json=JSON.stringify(archive,null,2).replace(/[\u007f-\uffff]/g,char=>'\\u'+char.charCodeAt(0).toString(16).padStart(4,'0'));
  const coverage=backupCoverage(archive),summary=backupSummary(archive);
  const result={archive,summary,coverage,filename,json,port:state.port};
  state.rippleBackup=result;state.backup=result;state.backupApproved=null;
  $('backup-role').value='ripple';$('backup-json').value=json;$('backup-json-view').hidden=false;
  $('ripple-summary').textContent=`Verified Ripple identity ${payload.publicKey.slice(0,12)}. ${coverage.summaryText}`;
  $('backup-summary').textContent=`Ripple backup verified. Download requested: ${filename}. ${coverage.notIncludedText} Keep it private.`;
  download(filename,json,'application/json');
  notice('Ripple backup verified and ready. Keep the JSON private.');
  return result;
}
async function captureRippleBackup() {
  if(restoreWorkflowBlocked())fail('Finish the pending write, reset, migration or recovery before reading Ripple.');
  if(state.esp||$('already-bootloader').checked)fail('Start Ripple normally before reading its loaded identity. USB backup cannot read the key while the device is in the bootloader.');
  const selected=chooseRippleUsbDevice();
  clearBackupJson();state.backup=null;state.backupApproved=null;
  const capture=await captureRippleUsb(await selected,{progress});
  return saveRippleBackup(ripplePayload(capture));
}
function rememberWadameshBackup(result) {
  state.wadameshBackup=result;
  const p=result.archive.payload;
  $('wadamesh-summary').textContent=`Verified identity ${p.publicKey.slice(0,12)}: ${p.contacts.length} contacts, ${p.channels.length} channel slots, ${p.wadamesh.files.length} original settings files. `+(p.wadamesh.files.length?'Saved files require offline copyback to the same device/storage layout. ':'Add meshcomod or prefs for UI and Wi-Fi preferences unavailable over USB. ')+`${p.wadamesh.filesExcluded} selected files excluded.`;
}
function showSettingsBackup(result,label){
  const {archive,filename,json,coverage}=result,repairNote=contactNameRepairNote(archive.payload);
  $('backup-json').value=json;$('backup-json-view').hidden=false;
  $('backup-summary').textContent=`${label} verified. Download requested: ${filename}. ${coverage.summaryText}${repairNote} ${coverage.notIncludedText} Keep it private.`;
  notice(`${label} ready.${repairNote} Keep the JSON private.`);
}
function downloadSettingsBackup(result,label='Backup'){
  download(result.filename,result.json,'application/json');
  showSettingsBackup(result,label);
}
async function downloadBluetoothSettingsBackup(result,assertCurrent=()=>{}){
  assertCurrent();
  const requested=appleMobile&&await requestLocalBackupDownload(result.filename,result.json);
  assertCurrent();
  if(requested)showSettingsBackup(result,'Bluetooth backup');
  else downloadSettingsBackup(result,'Bluetooth backup');
}
function saveWadameshBackup(archive,{port=null,downloadFile=true}={}) {
  verifyBackup(archive);
  const filename=`wadamesh.config_backup.web.${new Date().toISOString().replace(/[:.]/g,'-')}.json`;
  const json=JSON.stringify(archive,null,2).replace(/[\u007f-\uffff]/g,char=>'\\u'+char.charCodeAt(0).toString(16).padStart(4,'0'));
  const result={archive,summary:backupSummary(archive),coverage:backupCoverage(archive),filename,json,port};
  state.backup=result;state.backupApproved=null;
  if(downloadFile){rememberWadameshBackup(result);downloadSettingsBackup(result,'Wadamesh backup');}
  return result;
}
async function captureBackup({wadamesh=false,downloadFile=true,detectedDevice=null,onProgress=progress,bootloaderTarget=null}={}) {
  if(wadamesh){
    if(restoreWorkflowBlocked())fail('Finish the pending device operation before backing up Wadamesh.');
    $('backup-role').value='companion';
  }
  if(!bootloaderTarget&&$('backup-role').value==='ripple')return captureRippleBackup();
  if(dfuIds.has(portId(state.port))||$('already-bootloader').checked||currentManualNrfDfu()||currentAcknowledgedNrfDfu()){if(!await tryBackupApplication())throw backupApplicationRequired();}
  requireMeshCoreApplication();
  if(!detectedDevice){clearBackupJson();state.backup=null;state.backupApproved=null;}
  const port=state.port,generation=state.generation;
  const archive=await linkOperation(async link=>{
    if(bootloaderTarget){
      const device=await readApplication(link,{expectedCompanionKey:bootloaderTarget.switchToBinary?bootloaderTarget.publicKey:null});
      if(device.role!=='companion'||device.publicKey!==bootloaderTarget.publicKey||applicationBoard(device).hardware!==bootloaderTarget.hardware)
        fail('The expected Companion did not answer in binary mode on the selected USB port.');
      return new MeshCore(link).backup(onProgress);
    }
    const device=detectedDevice||($('backup-role').value==='auto'?await readApplication(link):null);
    if(!device && !state.device) { try {await readApplication(link);}catch{/* Explicit interface choice is still attempted and independently validates identity. */} }
    requireMeshCoreApplication();
    return (device?.role||$('backup-role').value)==='common-cli'?backupCommonCli(link,onProgress):new MeshCore(link).backup(onProgress);
  });
  if(state.port!==port||state.generation!==generation)fail('Selected port changed during backup. Select and back up the intended radio again.');
  if(detectedDevice){
    const payload=verifyBackup(archive);
    if(payload.publicKey!==detectedDevice.publicKey||payload.role!==detectedDevice.role)fail('The connected application does not match the detected radio.');
  }
  if(wadamesh||archive.payload.wadamesh){
    if(archive.payload.role!=='companion')fail('Wadamesh backup requires a verified companion response.');
    return saveWadameshBackup(archive.payload.wadamesh?archive:sealBackup({...verifyBackup(archive),wadamesh:{version:1,files:[],filesExcluded:0}}),{port,downloadFile});
  }
  onProgress(1,'Preparing the backup file…');
  const info=port.getInfo(),native=await exportNativeBackup(archive,{usbIdentity:{vendor_id:info.usbVendorId??null,product_id:info.usbProductId??null},deviceHint:state.device?.model||$('hardware').value,sealNative:args=>(state.planner ||=new BrowserPlanner()).call('sealBackup',args)});
  if(state.port!==port||state.generation!==generation)fail('Selected port changed during backup. No saved-backup approval was retained; select and back up the intended radio again.');
  const summary=backupSummary(archive),completeness=native.payload?.completeness;if(completeness){summary.complete=completeness.status==='api-snapshot-complete';summary.reasons=[...new Set([...summary.reasons,...(completeness.missing_required||[]).map(n=>'Missing '+n),...(completeness.optional_errors||[]).map(n=>'Query failed: '+n)])];}
  const filename=`mc.config_backup.web.${new Date().toISOString().replace(/[:.]/g,'-')}.json`;
  const coverage=backupCoverage(archive,native),json=JSON.stringify(native,null,2);state.backup={archive,summary,coverage,filename,port,json};
  onProgress(1,'Settings backup ready.');
  if(downloadFile)downloadSettingsBackup(state.backup);
  return state.backup;
}
function earlyUsbBackupCurrent(backup=state.earlyUsbBackup){
  return !!backup&&state.earlyUsbBackup===backup&&backup.port===state.port&&backup.device===state.device&&
    !continuingDeviceFlow()&&$('backup-role').value===backup.role&&!directFlashSelected()&&!$('already-bootloader').checked&&
    !currentManualNrfDfu()&&!currentAcknowledgedNrfDfu();
}
function discardEarlyUsbBackup(){
  const backup=state.earlyUsbBackup;
  state.earlyUsbBackup=null;
  if(backup?.result&&state.backup===backup.result){
    state.backup=null;
    if($('backup-summary').textContent===keptUsbBackupSummary)$('backup-summary').textContent='';
    if($('progress-label').textContent===earlyUsbBackupReady)progress(0,'Review your selection before flashing.');
  }
}
function canQueueUsbBackupReview(){
  const backup=state.earlyUsbBackup;
  return !!backup?.reading&&!backup.reviewQueued&&earlyUsbBackupCurrent(backup)&&canPrepareSelectedFirmware()&&!missingCatalogErase();
}
const earlyUsbBackupReady='Settings backup ready.';
const keptUsbBackupSummary='Settings backup kept in this tab. Review & flash to save it.';
function startEarlyUsbBackup(){
  const {port,device}=state;
  if(state.busy||state.earlyUsbBackup||!state.boardDetected||!canPrepareSelectedFirmware()||device?.firmwareFamily!=='meshcore'||
    !currentApplicationEvidence()||$('backup-role').value!=='auto'||!['common-cli','companion'].includes(device.role)||!/^[a-f0-9]{64}$/i.test(device.publicKey||''))return;
  const backup={port,device,role:'auto',reading:true,reviewQueued:false,result:null,task:null};
  state.earlyUsbBackup=backup;
  if(!earlyUsbBackupCurrent(backup)||dfuIds.has(portId(port))){discardEarlyUsbBackup();return;}
  backup.task=operation(async()=>{
    const report=(value,message='Reading settings backup…')=>{
      if(earlyUsbBackupCurrent(backup)){
        backup.message=message;
        progress(value,backup.reviewQueued?`Review queued · ${message}`:message);
      }
    };
    try {
      report(0);
      const result=await captureBackup({downloadFile:false,detectedDevice:device,onProgress:report});
      if(!earlyUsbBackupCurrent(backup))return;
      backup.result=result;
      progress(1,earlyUsbBackupReady);
    }catch{
      if(earlyUsbBackupCurrent(backup))progress(0,'Settings backup could not be read yet. Review & flash will try again.');
    }finally{
      backup.reading=false;
      if(state.earlyUsbBackup===backup&&!backup.result)discardEarlyUsbBackup();
    }
  },{resumeWorkflow:false});
  return backup.task;
}
async function askToSaveBackup(result,assertCurrent,{detail='',label='Backup'}={}){
  const coverage=result.coverage||backupCoverage(result.archive);
  const answer=await choose('Save settings backup?',
    ['Your settings backup is ready. Keep the file private.',detail].filter(Boolean).join(' '),
    [['stop','Cancel update'],['continue','Continue without saving'],['save-stop','Save backup & cancel update'],['save','Save backup & continue']],
    {backupDetails:[contactNameRepairNote(result.archive.payload).trim(),coverage.notIncludedText].filter(Boolean).join(' ')});
  assertCurrent();
  const saved=answer==='save'||answer==='save-stop';
  if(saved)saveUpdateBackup(result,assertCurrent,label);
  return {saved,cancelled:answer!=='continue'&&answer!=='save'};
}
function saveUpdateBackup(result,assertCurrent,label='Backup'){
  assertCurrent();
  downloadSettingsBackup(result,label);
  if(result.archive.payload.wadamesh)rememberWadameshBackup(result);
}
async function tryUpdateSettingsBackup(capture,assertCurrent){
  try{return await capture();}
  catch(error){
    assertCurrent();
    if(!await confirm('Backup could not be created',error.message,'Continuing will update the firmware without a newly verified backup.','CONTINUE WITHOUT BACKUP'))throw error;
    assertCurrent();
    return null;
  }
}
function stopUpdateWithBackup(saved=false){
  const message=saved?'Backup download started. Update cancelled.':'Update cancelled. Settings backup kept in this tab.';
  throw Object.assign(new Error(message),{code:'BACKUP_REVIEW_CANCELLED'});
}
function keepBluetoothBackupAndCancel(session,result,saved=false){
  if(saved)session.backup=result;
  session.pendingBackup=saved?null:result;
  bluetoothStatus(session);
  stopUpdateWithBackup(saved);
}
function backupBeforeBootloaderWrite(pkg=state.pkg){
  return pkg?.architecture==='nrf52'&&['bootloader','softdevice','softdevice_bootloader'].includes(pkg.kind)
    || pkg?.architecture==='esp32'&&pkg.expert===true;
}
async function ensureMergedCompanionBackup(){
  const {port,generation,device,pkg}=state;
  const item=selectedMergedCompanionItem();
  if(!port||!pkg?.merged||!item||state.item!==item||device?.role!=='companion'||
     applicationBoard(device).hardware!==item.hardware||!currentApplicationEvidence()||$('already-bootloader').checked){
    fail('Connect the exact running Companion over USB before preparing the merged install with restore.');
  }
  if(state.automaticSha!==pkg.sha256&&item.sha256!==pkg.sha256)fail('The merged release image needs a verified SHA-256 before erasing the Companion.');
  const sourceMac=await linkOperation(link=>new MeshCore(link).cli(MERGED_COMPANION_MAC_COMMAND)).then(mergedCompanionMac,()=>null);
  if(state.port!==port||state.generation!==generation)fail('USB port changed while checking the Companion chip identity.');
  const result=await captureBackup({downloadFile:false,detectedDevice:device});
  mergedCompanionBackup(result.archive,device.publicKey);
  if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.device!==device||!wantsMergedCompanionBackup())fail('The Companion or merged firmware changed during backup.');
  state.backupApproved={sha256:pkg.sha256,port,publicKey:device.publicKey,mergedSourceMac:sourceMac,sourceFirmware:'esp32-merged-restore',archive:result.archive,settingsJson:result.json};
}
async function ensureBackup() {
  if(state.migration||state.recovery||state.espRecovery||(state.backupApproved?.sha256===state.pkg?.sha256&&state.backupApproved?.port===state.port))return;
  if(wantsMergedCompanionBackup())return ensureMergedCompanionBackup();
  const reinstall=bootloaderApplicationToReinstall(state.pkg);
  if(reinstall&&state.port&&(dfuIds.has(portId(state.port))||$('already-bootloader').checked||currentManualNrfDfu()||currentAcknowledgedNrfDfu())){
    state.backupApproved={sha256:state.pkg.sha256,port:state.port,sourceFirmware:'bootloader-reinstall'};
    return;
  }
  const bootloaderPackage=backupBeforeBootloaderWrite();
  const saveAutomatically=bootloaderPackage||(state.installMode==='update'&&!state.pkg?.destructive&&!state.pkg?.erase&&!state.pkg?.merged);
  if(state.skipBackupForOperation&&(!bootloaderPackage||isMeshtasticMigration())){
    if(!state.port)fail('Choose the intended radio’s USB port before continuing without backup.');
    state.backupApproved={sha256:state.pkg?.sha256||'touch',port:state.port,publicKey:state.device?.publicKey||null,skipped:true,...(isMeshtasticMigration()?{sourceFirmware:'meshtastic'}:{})};
    return;
  }
  if($('backup-role').value==='ripple'){
    const result=state.rippleBackup;
    if(!result)fail('Use Back up Ripple first, then prepare the update.');
    const payload=verifyBackup(result.archive);
    if(payload.source.method!=='usb-jtag')fail('An SD-file backup does not identify the selected USB chip. Make a Ripple USB backup before automatic preparation, or keep the SD backup and explicitly choose Skip backup.');
    const port=state.port,generation=state.generation,pkg=state.pkg;
    const answer=await choose('Ripple backup JSON','The verified key belongs to '+payload.source.mac+'. The selected USB chip must match before any firmware write.',[['stop','Stop'],['continue','Continue with flashing']],{backupJson:result.json,backupDetails:result.coverage.notIncludedText});
    if(answer!=='continue')fail('Preparation stopped before reset or flash.');
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.rippleBackup!==result)fail('Selected device, firmware or Ripple backup changed. Prepare again.');
    state.backup={...result,port};
    state.backupApproved={sha256:state.pkg?.sha256||'touch',port,publicKey:payload.publicKey,sourceMac:payload.source.mac,sourceFirmware:'ripple'};
    return;
  }
  const bootloader=dfuIds.has(portId(state.port))||$('already-bootloader').checked||currentManualNrfDfu()||currentAcknowledgedNrfDfu();
  const bluetooth=bluetoothBackupForUpdate();
  if(bluetooth&&(bootloader||canUseBluetoothHandoff())){
    const port=state.port,generation=state.generation,pkg=state.pkg;
    const {backup,device}=bluetooth;
    const action=bootloader?'Use Bluetooth backup':'Enter USB DFU';
    const next=bootloader?'Confirm the USB DFU port is the same physical radio.':'Confirm the USB port is the same physical radio. It will restart into DFU and Chrome may ask you to select its new USB port.';
    const assertCurrent=()=>{
      if(state.port!==port||state.generation!==generation||state.pkg!==pkg||bluetoothBackupForUpdate()!==bluetooth||bluetooth.backup!==backup)fail('The selected USB port, firmware or Bluetooth backup changed. Review again.');
    };
    const result=backup||await tryUpdateSettingsBackup(()=>captureBluetoothBackup({downloadFile:false}),assertCurrent);
    assertCurrent();
    if(state.device?.publicKey!==device.publicKey){
      const answer=await choose(bootloader?'Use the Bluetooth backup?':'Restart the Bluetooth-backed radio into USB DFU?',
        `${next} Bluetooth radio: ${device.name||device.model} (${device.publicKey.slice(0,12)}).`,
        [['stop','Cancel update'],['continue',action]]);
      assertCurrent();
      if(answer!=='continue'){
        if(!backup&&result)keepBluetoothBackupAndCancel(bluetooth,result);
        fail('Preparation stopped before flashing.');
      }
    }
    if(result){
      if(!backup)await downloadBluetoothSettingsBackup(result,assertCurrent);
      bluetooth.pendingBackup=null;
      bluetooth.backup=result;state.backup={...result,port};
      bluetoothStatus(bluetooth);
    }
    state.backupApproved={sha256:pkg.sha256,port,publicKey:device.publicKey,sourceFirmware:'meshcore-bluetooth',...(result?{filename:result.filename}:{skipped:true})};
    return;
  }
  if(bootloader) {
    const port=state.port,generation=state.generation,pkg=state.pkg;
    const blocked=currentImageBlocked();
    const answer=await choose('Backup needs application mode',blocked?blockedBackupAdvice:'Settings cannot be read from DFU/ROM. Return to the running application to take a fresh backup, or continue without backup.',[['cancel','Stop'],...(blocked?[]:[['application','Return to application & back up']]),['skip','Continue without backup']]);
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg)fail('The selected radio or firmware changed while the DFU backup question was open. Prepare again; no backup approval was retained.');
    if(answer==='application'){
      if(blocked||currentImageBlocked())fail(blockedBackupAdvice);
      if(!await tryBackupApplication({restartDfu:true}))throw backupApplicationRequired();
      return ensureBackup();
    }
    if(answer!=='skip')fail('Cancelled before bootloader commands.');
    state.backupApproved={sha256:state.pkg?.sha256||'touch',port:state.port,publicKey:null,skipped:true,sourceFirmware:'bootloader'};return;
  } else if(isBootloaderInfo()) {
    const port=state.port,generation=state.generation,pkg=state.pkg;
    const answer=await choose('Continue without an application backup?','Only INFO_UF2.TXT has been read. It identifies a bootloader hint, not running settings or a backup. '+bootloaderInfoWarning,[['cancel','Stop'],['skip','Continue without backup']]);
    if(answer!=='skip')fail('Cancelled before reset or flash.');if(state.port!==port||state.generation!==generation||state.pkg!==pkg)fail('Selected radio or firmware changed. Prepare again.');
    state.backupApproved={sha256:state.pkg?.sha256||'touch',port,publicKey:null,skipped:true,sourceFirmware:'bootloader'};return;
  } else if(isMeshtastic()) {
    const port=state.port,generation=state.generation,pkg=state.pkg,device=state.device;
    const answer=await choose('Move this Meshtastic radio to MeshCore?',meshtasticMigrationWarning+' This page can identify the board, but does not create or restore Meshtastic configuration backups.',[['cancel','Stop'],['skip','Continue to MeshCore without backup']]);
    if(answer!=='skip')fail('Cancelled before reset or flash.');
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.device!==device)fail('Selected device or firmware changed. Prepare again before continuing.');
    state.backupApproved={sha256:state.pkg?.sha256||'touch',port:state.port,publicKey:null,skipped:true,sourceFirmware:'meshtastic'};return;
  } else if(canRestartNrfApplication()&&state.applicationProbeFailed) {
    const port=state.port,generation=state.generation,pkg=state.pkg,hardware=selectedHardware();
    const answer=await choose('Settings backup unavailable over USB',`USB did not identify the radio. Confirm the selected port belongs to your ${hardware}. Cancel and connect the same Companion over Bluetooth to back it up, or restart into USB DFU now. The USB name and product ID can change.`,[['cancel','Cancel update'],['skip','Restart without backup']]);
    if(answer!=='skip')fail('Preparation stopped before reset or flash.');
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg||selectedHardware()!==hardware||!canRestartNrfApplication())fail('The selected radio or firmware changed. Review again.');
    state.backupApproved={sha256:pkg.sha256,port,publicKey:null,skipped:true};
    return;
  }
  const port=state.port,generation=state.generation,pkg=state.pkg;
  const assertCurrent=()=>{
    if(state.port!==port||state.generation!==generation||state.pkg!==pkg)fail('Selected device or firmware changed while the backup window was open. Review again.');
  };
  let saved=false;
  const result=await tryUpdateSettingsBackup(async()=>{
    const staged=state.earlyUsbBackup?.result;
    if(!bootloaderPackage&&staged?.json&&staged===state.backup&&earlyUsbBackupCurrent()){
      state.earlyUsbBackup=null;return staged;
    }
    return captureBackup({downloadFile:false});
  },assertCurrent);
  assertCurrent();
  if(result){
    const device=state.device,role=$('backup-role').value;
    try{
      const label=result.archive.payload.wadamesh?'Wadamesh backup':'Backup';
      const assertBackupCurrent=()=>{
        assertCurrent();
        if(state.backup!==result||result.port!==port||state.device!==device||$('backup-role').value!==role)fail('The current backup changed. Review again.');
      };
      if(saveAutomatically){
        saveUpdateBackup(result,assertBackupCurrent,label);
        saved=true;
      }else{
        const decision=await askToSaveBackup(result,assertBackupCurrent,{label});
        saved=decision.saved;
        if(decision.cancelled){
          state.earlyUsbBackup={port,device,role,result};
          if(!saved)$('backup-summary').textContent=keptUsbBackupSummary;
          progress(1,saved?'Backup download started. Update cancelled.':earlyUsbBackupReady);
          stopUpdateWithBackup(saved);
        }
      }
    }finally{
      if(!saved&&state.backup===result&&state.earlyUsbBackup?.result!==result){
        state.backup=null;
        $('backup-summary').textContent='No backup file was saved.';
      }
    }
  }
  if(!state.device)try{await linkOperation(readApplication);}catch(error){log(`Application identity unavailable: ${error.message}`);}
  assertCurrent();
  state.backupApproved={sha256:pkg?.sha256||'touch',port,publicKey:state.device?.publicKey||null,...(saved?{filename:result.filename}:{skipped:true})};
}
function selectedHardware(){return state.item?.hardware||$('hardware').value||state.recovery?.hardware||'';}
function matchingBluetoothBackup(){
  const session=state.bluetooth;
  if(session?.device.role!=='companion'||!(session.backup||session.link.connected)||
      bluetoothBoard()?.hardware!==canonicalHardware(selectedHardware()))return null;
  const usbKey=state.device?.publicKey;
  return !usbKey||usbKey===session.device.publicKey?session:null;
}
function bluetoothBackupForUpdate(){
  const pkg=state.pkg;
  if(pkg?.architecture==='nrf52'&&backupBeforeBootloaderWrite(pkg))return matchingBluetoothBackup();
  if(state.installMode!=='update'||pkg?.architecture!=='nrf52'||pkg.kind!=='application'||pkg.mode!==4||pkg.erase||pkg.destructive||pkg.expert)return null;
  return matchingBluetoothBackup();
}
function canUseBluetoothHandoff(){
  return !state.handoff&&(!directFlashSelected()||backupBeforeBootloaderWrite())&&nrfApplicationUsbIds.includes(portId(state.port))&&!!bluetoothBackupForUpdate();
}
function canRestartNrfApplication(){
  // A BLE-only app can still expose native CDC for the 1200-baud restart.
  // Only offer it after a target is chosen. DFU requires a new port selection.
  if($('already-bootloader').checked||state.installMode!=='update'||continuingDeviceFlow()||state.device||currentNrfLastAttempt()||
    !nrfApplicationUsbIds.includes(portId(state.port))||!selectedHardware()||!selectedNrfFirmware())return false;
  const pkg=state.pkg;
  return !pkg||(pkg.kind==='application'&&pkg.mode===4&&!pkg.erase&&!pkg.destructive&&!pkg.expert);
}
function nrfSoftwareDfuAdvice(){
  return state.applicationProbeFailed&&state.installMode==='update'&&nrfApplicationUsbIds.includes(portId(state.port))
    ?'Select your physical board and its update build. Review & flash can restart it into USB DFU. The USB name and product ID can change.'
    :'';
}
function nrfDfuPortGuidance(){
  const hardware=canonicalHardware(selectedHardware()||bluetoothBoard()?.hardware);
  const entry=hardware==='LilyGo T-Echo'?'Quickly double-tap the T-Echo\'s upper-left Reset button.'
    :hardware==='Heltec Mesh Node T096'?'Quickly press the T096 RESET button twice.'
    :'Enter USB DFU using the radio\'s bootloader controls.';
  return `USB ${portId(state.port)} is the running application's USB interface. ${entry} Then choose the same radio's newly appeared DFU port.`;
}
function requireNrfDfuPort(){
  if(!nrfApplicationUsbIds.includes(portId(state.port))||currentAcknowledgedNrfDfu())return;
  state.nrfDfuPortRequired=state.port;
  $('already-bootloader').checked=false;
  updateConnectionChoice();
  fail(nrfDfuPortGuidance());
}
function boardAssessment(pkg){return assessBoard(pkg,{selectedHardware:selectedHardware(),deviceModel:isBootloaderInfo()?'':state.device?.model||state.recovery?.deviceModel||''});}
function firmwareBoardDevice(){
  return {...state.device,model:isBootloaderInfo()?'':state.device?.model||state.recovery?.deviceModel||'',usbInfo:state.port?.getInfo?.()||{},chipId:state.esp?.loader?.chip?.IMAGE_CHIP_ID??currentEspChipInfo()?.chipId};
}
function firmwareBoardAssessment(pkg=state.pkg){
  const device=firmwareBoardDevice(),check=assessFirmwareBoard({pkg,hardware:selectedHardware(),device,items:state.items,plan:state.plan});
  const display=wadameshDisplayAssessment({item:wadameshImageMetadata(pkg),device});
  if(display.status==='mismatch')return {...check,status:'mismatch',requiresOverride:true,reason:display.reason+' '+check.reason};
  if(display.status==='unknown')return {...check,status:check.status==='mismatch'?'mismatch':'unknown',requiresOverride:true,reason:display.reason+' '+check.reason};
  return check;
}
// Approvals live only on this call stack. A reconnect, image/board edit or new
// identity revokes them, including edits made while another dialog is open.
function firmwareWriteScope(pkg,plan){
  const port=state.port,generation=state.generation,hardware=selectedHardware(),hardwareValue=$('hardware').value,device=state.device,erase=plan.erasePkg,installMode=state.installMode,directory=state.directory,driveInfo=plan.uf2Info;
  const evidence=JSON.stringify(firmwareBoardDevice()),assessment=JSON.stringify(firmwareBoardAssessment(pkg)),protectedAssessment=pkg.architecture==='nrf52'?JSON.stringify(boardAssessment(pkg)):null,eraseAssessment=erase?JSON.stringify([firmwareBoardAssessment(erase),boardAssessment(erase)]):null;
  const sha256=pkg.sha256,payloadHash=pkg.payloadHash;
  return ()=>{
    if(state.pkg!==pkg||state.plan!==plan||state.port!==port||state.generation!==generation||state.installMode!==installMode||state.directory!==directory||plan.uf2Info!==driveInfo||selectedHardware()!==hardware||$('hardware').value!==hardwareValue||state.device!==device||pkg.sha256!==sha256||pkg.payloadHash!==payloadHash||plan.erasePkg!==erase||JSON.stringify(firmwareBoardDevice())!==evidence||JSON.stringify(firmwareBoardAssessment(pkg))!==assessment||(pkg.architecture==='nrf52'&&JSON.stringify(boardAssessment(pkg))!==protectedAssessment)||(erase&&JSON.stringify([firmwareBoardAssessment(erase),boardAssessment(erase)])!==eraseAssessment))fail('Radio, firmware or board evidence changed during confirmation. Review again; no write was authorized.');
  };
}
async function acknowledgeFirmwareBoard(pkg,assertCurrent){
  const check=firmwareBoardAssessment(pkg),protectedCheck=pkg.architecture==='nrf52'?boardAssessment(pkg):null;
  if(!check.requiresOverride&&!protectedCheck?.requiresOverride)return check;
  const protectedMismatch=protectedCheck?.requiresOverride&&['rak3401','rak4631'].includes(protectedCheck.payloadFamily)&&['rak3401','rak4631'].includes(protectedCheck.deviceFamily)&&protectedCheck.payloadFamily!==protectedCheck.deviceFamily;
  const mismatch=check.status==='mismatch'||protectedMismatch,title=mismatch?'Firmware board mismatch':'Board compatibility is unverified';
  const detail=[check.reason,protectedCheck?.requiresOverride?protectedCheck.reason:'',selectedHardware()||'No hardware selected',pkg.name].filter(Boolean).join('\n');
  const accepted=await confirm(title,detail,mismatch?'A mismatched build may need SWD recovery. Chip-family checks still apply.':'Continue only if this build matches your physical radio.',protectedCheck?.token||(mismatch?'FLASH MISMATCHED BOARD':'FLASH UNVERIFIED BOARD'));
  assertCurrent();if(!accepted)fail('Board override cancelled before writing.');return check;
}
async function erasePackage() {
  const file=$('erase-file').files[0],url=$('erase-source').value,port=state.port,generation=state.generation,final=state.pkg;
  const assertCurrent=()=>{if(state.port!==port||state.generation!==generation||state.pkg!==final||$('erase-file').files[0]!==file||$('erase-source').value!==url)fail('The selected radio, final firmware or erase utility changed. Inspect again; no erase or write was performed.');};
  let name,bytes;
  if(file){if(file.size>(4<<20))fail('Erase ZIP exceeds 4 MiB.');name=file.name;bytes=new Uint8Array(await file.arrayBuffer());}
  else {if(!url)fail('Select this board’s erase ZIP, or choose its exact local erase ZIP. The final firmware has not been written.');name=new URL(url).pathname.split('/').pop();try{bytes=await boundedFetch(url);}catch(error){ $('download-firmware').href=httpsUrl(url);revealPanel('image-details');revealPanel('nrf-actions');fail(`Could not automatically download ${name}: ${error.message} Download the exact erase ZIP using Download, choose it under Erase ZIP, then inspect again. No erase or write was performed.`);}}
  assertCurrent();
  const pkg=inspectFirmware(name,bytes);if(pkg.architecture!=='nrf52'||pkg.kind!=='application'||!pkg.erase)fail('Guided erase requires an application erase ZIP, never a bootloader/SoftDevice component. Load component replacements separately.');
  if(!/^official (?:SoftDevice v[67] erase payload|QSPI formatter payload\b)/.test(pkg.eraseEvidence||'')&&!await confirm('Custom erase application',`${pkg.name}\nPayload SHA-256 ${pkg.payloadHash}`,'Only the name marks this as an erase application. It is not one of the known official utilities. This permission does not waive board checks or the separate wipe acknowledgement.','CUSTOM ERASE'))fail('Custom erase cancelled.');assertCurrent();return pkg;
}
$('choose-erase-file').onclick = () => {
  if (!$('erase-source').options.length) showEraseSources([]);
  revealPanel('nrf-actions');
  $('erase-file').focus?.();
};
$('muzi-erase-usb').onclick = () => operation(async () => {
  const selected = muziBaseModel(missingCatalogErase()?.hardware);
  if (!selected) fail('Choose the Muzi build under Erase & new install first.');
  const port = state.port, generation = state.generation;
  const current = () => state.port === port && state.generation === generation && !continuingDeviceFlow();
  const erased = await linkOperation(async link => {
    const device = await readApplication(link);
    const model = muziBaseModel(device.model);
    if (!model || (selected[1] && model[1] && selected[1].toLowerCase() !== model[1].toLowerCase()) ||
        device.role !== 'companion' || !(device.protocol >= 14)) {
      fail('Select the running application USB port of the matching Muzi Keymind Full Companion.');
    }
    const core = new MeshCore(link);
    const version = /keymind/i.test(device.version) ? device.version : cleanCliReply(await core.cli('ver'), 'ver');
    if (!/keymind/i.test(version)) fail('USB settings erase requires a running Keymind Companion. Use the Muzi USB erase guide for bootloader recovery.');
    if (!current()) fail('The selected radio changed. Choose the intended Companion again.');
    if (!await confirm('Erase this Muzi Companion?', [device.model, device.name, version, device.publicKey].filter(Boolean).join('\n'),
      'This immediately erases the node identity, contacts, channels and settings on the connected radio. Cancel to back up first.', 'ERASE COMPANION', {detailLines:true})) return false;
    if (!current()) fail('The selected radio changed before erase.');
    let reply;
    try {
      notice('Erasing storage. Keep the radio powered while it formats.');
      reply = cleanCliReply(await new MeshCore(link, {timeoutMs:60000}).cli('erase'), 'erase');
    } catch (error) {
      fail(`Erase completion is unknown. The command was sent once. Keep the radio powered. USB reported: ${error.message}`);
    } finally {
      invalidateApplicationEvidence();
      state.portLabelEvidence = null;
    }
    if (reply !== 'File system erase: OK') fail(`The Companion did not confirm a complete erase. Radio reply: ${reply || '(empty)'}`);
    log(reply);
    return true;
  });
  if (erased && current()) {
    await setInstallMode('update');
    notice('Companion confirmed the storage erase. Restart the radio. For Bluetooth, forget the old pairing on your phone and add the radio again in the app. Use Muzi Base and SuperBase USB firmware if you need to reinstall.');
  }
});
function payloadFirmwareIdentity(pkg) {
  let identity=pkg.architecture==='nrf52'?pkg.firmwareIdentity:endfIdentity(pkg.payload);
  if(!identity&&pkg.merged){const fileOffset=pkg.flashOffset??0;for(const part of state.esp?.plan?.parts||[]){const start=part.offset-fileOffset;if(part.type!==0||start<0||start>=pkg.payload.length)continue;let end=Math.min(start+part.size,pkg.payload.length);while(end>start&&pkg.payload[end-1]===255)end--;identity=endfIdentity(pkg.payload.subarray(start,end));if(identity)break;}}
  return identity;
}
function firmwareDowngradeWarning(pkg=state.pkg,item=state.item) {
  if(isWadamesh(item)||wadameshSelected())return '';
  if(isNonMeshCore())return '';
  if(pkg&&(pkg.expert||pkg.erase||(pkg.architecture==='nrf52'&&pkg.kind!=='application')))return '';
  const identity=pkg?payloadFirmwareIdentity(pkg):null,name=pkg?.name||item?.name||'';
  // Bootloader/SoftDevice versions are not application versions. A verified
  // application identity outranks either a catalog label or a custom filename.
  if(!identity&&(/(?:^|[_.\s-])(?:bootloader|softdevice|erase|formatter|format)(?:[_.\s-]|$)|^R_/i.test(name)))return '';
  const filenameVersion=/(?:^|[^A-Za-z0-9])(v\d+(?:\.\d+){1,3})(?!\d|\.\d)/i.exec(name)?.[1];
  return firmwareVersionWarning(state.device?.version,identity?.versionText||item?.version||filenameVersion);
}
function refreshFirmwareWarnings() {
  const pkg=state.pkg;
  $('image-warning').textContent=pkg&&!completedFirmwareSelection()?.verified?[...pkg.warnings,radioDefaultsSummary(),firmwareDowngradeWarning(pkg),...(selectedBootloader(pkg)?[bootloaderReinstallWarning(selectedBootloader(pkg))]:[]),...(selectedRecovery(pkg)?[recoveryWarning]:[])].filter(Boolean).join(' '):'';
}
function verificationRecord(pkg,{requiresStorageLayout=false}={}) {
  const identity=payloadFirmwareIdentity(pkg);
  const family=pkg.architecture==='nrf52'?boardAssessment(pkg).payloadFamily:'unknown',model=isNonMeshCore()?null:state.device?.model||state.recovery?.deviceModel||null,roleText=state.item?.role||pkg.name,role=/companion/i.test(roleText)?'companion':/repeater|room|sensor/i.test(roleText)?'common-cli':null;
  const catalogRole=state.item?.name===pkg.name&&['repeater','roomServer','sensor'].includes(state.item?.role)?state.item.role:null;
  const sourceHash=state.radioDefaults?.sourceSha256||pkg.sha256;
  const verifiedSource=state.item?.sha256===sourceHash||state.radioDefaults?.verifiedSourceSha256===sourceHash;
  const catalogVersion=verifiedSource&&state.item?.name===(state.radioDefaults?.name||pkg.name)&&/^v?\d+\.\d+\.\d+(?:\.\d+)?(?:[-+].*)?$/.test(state.item?.version||'')?state.item.version:null;
  const completionAdvice=postFlashBleAdvice(pkg,state.item),startupAdvice=firstStartupAdvice(pkg);
  const settingsSummary=state.postFlashSettingsApproval?.sha256===pkg.sha256?state.postFlashSettingsApproval.plan.summary:null;
  const layoutRequired=pkg.architecture==='esp32'&&!!(requiresStorageLayout||state.migration||state.migrationApproval||state.plan?.needed||state.plan?.verified);
  const selection=pkg.architecture==='esp32'&&['a','b'].includes(state.plan?.slotSelection)?state.plan.slotSelection:null;
  const candidatePart=selection&&state.plan.sha256===pkg.sha256&&Array.isArray(state.plan.parts)&&Array.isArray(state.plan.addresses)&&state.plan.addresses.length===1?state.plan.parts.find(part=>part?.type===0&&part.subtype===(selection==='a'?0x10:0x11)&&part.offset===state.plan.addresses[0]):null;
  const selectedPart=candidatePart&&state.plan.parts.filter(part=>part?.type===0&&part.label===candidatePart.label).length===1?candidatePart:null;
  // The getter reports actual partition labels, not necessarily app0/app1.
  // Retain that inspected label/geometry across the ROM -> application handoff.
  const espSlot=selection?{selection,label:selectedPart?.label||null,offset:selectedPart?.offset??null,size:selectedPart?.size??null}:null;
  const approval=state.backupApproved,bluetoothKey=approval?.sourceFirmware==='meshcore-bluetooth'&&approval.sha256===pkg.sha256&&approval.port===state.port?approval.publicKey:null;
  const retainsIdentity=!pkg.destructive&&!state.recovery&&!bootloaderApplicationToReinstall(pkg);
  return {sha256:pkg.sha256,name:pkg.name,architecture:pkg.architecture,hardware:canonicalHardware(state.item?.hardware||selectedHardware())||null,publicKey:retainsIdentity?state.device?.publicKey||bluetoothKey:null,model:['rak4631','rak3401'].includes(family)&&rakFamily(model)!==family?null:model,family,role,...(catalogRole?{catalogRole}:{}),version:identity?.versionText||catalogVersion||null,...(layoutRequired?{requiresStorageLayout:true}:{}),...(isMergedEspInstall(pkg)?{espMerged:true}:{}),...(espSlot?{espSlot}:{}),...(completionAdvice?{completionAdvice}:{}),...(startupAdvice?{startupAdvice}:{}),...(settingsSummary?{postFlashSettingsSummary:settingsSummary}:{})};
}
function verificationModelMatches(expected,device){
  if(!expected.model||!device.model||expected.model.toLowerCase()===device.model.toLowerCase())return true;
  const before=detectBoard({items:state.items,deviceModel:expected.model}),after=detectBoard({items:state.items,deviceModel:device.model});
  if(before.hardware&&after.hardware&&canonicalHardware(before.hardware)===canonicalHardware(after.hardware))return true;
  // New Keymind firmware distinguishes these formerly shared model strings.
  // Accept that refinement only for the selected catalog target and the same
  // verified public identity, never by choosing one hidden/filtered variant.
  const shared=before.source==='shared-usb-product'||['Seeed Wio Tracker L1','Seeed SenseCAP Indicator'].includes(expected.model);
  const target=canonicalHardware(expected.hardware||'');
  return !!(shared&&target&&/^[a-f0-9]{64}$/i.test(expected.publicKey||'')&&device.publicKey===expected.publicKey&&after.hardware===target&&before.candidates.includes(target));
}
function queueVerification(pkg,options){if(wadameshSelected()||state.plan?.writesBootSlot===false||state.plan?.writesBootSlot===null){clearVerification();return;}state.verification=verificationRecord(pkg,options);persistFlow('verification','meshfirmware.verifyApplication');}
function completeNrfTransfer(pkg){
  const completionAdvice=postFlashBleAdvice(pkg,state.item),startupAdvice=firstStartupAdvice(pkg);
  state.finishedFirmware={sha256:pkg.sha256,verified:false,kind:pkg.erase?'erase':selectedRecovery(pkg)?'temporary-recovery':pkg.kind,...(completionAdvice?{completionAdvice}:{}),...(startupAdvice?{startupAdvice}:{})};
  if(pkg.erase){notice('Erase transfer completed; no application startup is claimed. Select the intended final firmware.');return;}
  const applicationIndex=$('artifact').value?Number($('artifact').value):-1,application=state.items[applicationIndex],normalBootloader=selectedBootloader(pkg);
  const returnToApplication=normalBootloader&&application?.architecture==='nrf52'&&application.hardware===state.item?.hardware&&matchesCatalogInstallMode(application,state.installMode);
  const backedUpBootloader=state.backupApproved?.sourceFirmware==='bootloader-shortcut'&&state.backupApproved.sha256===pkg.sha256;
  const temporary=selectedRecovery(pkg);
  if(temporary){
    clearVerification();state.recovery=null;persistFlow('recovery','meshfirmware.nrfRecovery');state.handoff=true;state.backupApproved=null;state.port=null;state.plan=null;state.generation++;$('port-status').textContent='Select same recovery DFU radio';
    notice(`Temporary R_${temporary.id} transfer completed; activation and installed identity remain unverified. Re-select the SAME radio's DFU port, then install the NORMAL bootloader for its actual physical board and reinstall the compatible application. Do not leave the allow-all recovery bridge installed.`);return;
  }
  if(pkg.kind==='application'){
    const reinstall=bootloaderApplicationToReinstall(pkg);
    queueVerification(pkg);
    if(reinstall&&state.verification)saveBootloaderBackup({...reinstall,phase:'verify',applicationSha:pkg.sha256});
    notice(reinstall?'Application transfer completed. Reconnect the same radio’s application USB port to verify and restore settings.':'DFU transfer completed. Flash a new device, or optionally reconnect this radio’s application port to verify startup.');
  }
  else{clearVerification();if(state.device)state.device.bootloaderVersion=null;notice('DFU component transfer completed. Installed bootloader/SoftDevice startup remains unverified; the completed recovery is released so you can select the application ZIP next.');}
  const recoveredApp=state.recovery&&pkg.kind==='application';
  state.recovery=null;persistFlow('recovery','meshfirmware.nrfRecovery');state.handoff=false;state.backupApproved=null;
  if(recoveredApp){state.installMode='update';installModeSource=null;syncInstallMode();}
  if(returnToApplication){
    const backup=state.bootloaderBackup;
    if(backedUpBootloader&&backup?.phase==='prepared'&&backup.bootloaderSha===pkg.sha256&&
      backup.applicationName===application.name&&backup.applicationUrl===application.url&&
      backup.hardware===canonicalHardware(application.hardware))saveBootloaderBackup({...backup,phase:'reinstall'});
    clearAutomaticSha();invalidateFirmwareSelection();$('artifact').value=String(applicationIndex);updateDownload();updateFirmwareSelectionSummary({item:application});
    state.port=null;state.handoff=true;$('port-status').textContent=pkg.kind==='bootloader'?'Check the same radio':'Select same DFU radio';
    notice(pkg.kind==='bootloader'?'Bootloader transfer completed. Reconnect the radio to check the version. If it stays in DFU, reinstall the selected application.':'Bootloader DFU transfer completed; the installed version is not yet verified. Your application build remains selected. Choose the same radio\'s DFU port, then select Review & flash to reinstall the application. Nothing is flashed automatically.');
  }
}
function requestAutomaticVerification(){
  const expected=state.verification,known=state.knownApplicationPort;
  if(state.busy||state.flashProgress||state.backupApplicationRequest||state.migrationApproval||state.migration||state.recovery||state.espRecovery||state.esp||state.plan||!expected||!known?.available)return;
  const merged=pendingMergedCompanionRestore(expected),key=merged?.publicKey||expected.publicKey;
  if(!/^[a-f0-9]{64}$/i.test(key||'')||key!==known.publicKey||state.pkg?.sha256!==expected.sha256||dfuIds.has(portId(known.port)))return;
  if(state.port&&state.port!==known.port&&!dfuIds.has(portId(state.port)))return;
  if(state.autoVerifyAttempt?.expected===expected)return;
  state.autoVerifyAttempt={expected,port:known.port};
  void operation(async()=>{
    // Reuse this page's exact previously read application object. For a
    // merged install the chip MAC must match before any backup data is sent.
    if(state.verification!==expected||state.knownApplicationPort!==known||!known.available||state.pkg?.sha256!==expected.sha256)return;
    state.autoVerificationRunning=true;state.port=known.port;state.generation++;state.backupApproved=null;$('already-bootloader').checked=false;controls();
    notice('Firmware transferred. Automatically checking startup on the previously authorized application port…');
    try{await verifyApplication({automaticReconnect:true});}
    catch(error){
      if(state.verification!==expected)return;
      state.knownApplicationPort=null;state.port=null;state.generation++;state.device=null;state.boardDetected=false;
      state.radioFailure={port:known.port,stage:'Startup verification'};
      const next=pendingMergedCompanionRestore()?' Use Reconnect to restore settings and choose the same radio\'s application port.':' Flash a new device, or use Verify previous device (optional) to choose the same radio\'s application port and retry.';
      notice(`Automatic startup verification did not complete: ${error.message}${next} No flash or reset was sent.`,true);log(`Automatic verification stopped: ${error.message}`);
    }finally{state.autoVerificationRunning=false;}
  });
}
function canVerifyWadameshProfile(){
  return wadameshSelected()&&!!state.port&&!state.verification&&!state.backupApplicationRequest&&!state.nrfPrepareResume&&!restoreWorkflowBlocked()&&!$('already-bootloader').checked&&!dfuIds.has(portId(state.port));
}
function wadameshConfigTargetCurrent(target){
  return !!target&&state.wadameshConfigTarget===target&&state.port===target.port&&state.generation===target.generation&&state.pkg===target.pkg&&state.item===target.item&&$('provider').value===target.provider&&state.finishedFirmware===target.finished&&canVerifyWadameshProfile();
}
async function readWadameshProfile(core,assertCurrent){
  const self=await core.self();assertCurrent();
  if(self.length<58||self[1]!==1)fail('The selected USB interface is not a compatible companion application.');
  const info=await core.info();assertCurrent();
  let version=await core.cli('version');assertCurrent();
  if(/^unknown command[.!]?$/i.test(cleanCliReply(version,'version'))){version=await core.cli('ver');assertCurrent();}
  const touch=isWadameshTakTouchProfile(info,cleanCliReply(version,'ver'));
  if(!isWadameshProtocolProfile(info,version)&&!touch)fail('The selected USB interface did not provide the reviewed Wadamesh-compatible profile. The running firmware remains unidentified.');
  const publicKey=Array.from(self.subarray(4,36),byte=>byte.toString(16).padStart(2,'0')).join('');
  if(!/^[a-f0-9]{64}$/.test(publicKey)||/^0+$/.test(publicKey))fail('The application did not report a valid public identity.');
  return {publicKey,maxTxDbm:self[3]<=40?self[3]:null,touch};
}
async function verifyWadameshProfile(){
  if(!canVerifyWadameshProfile())fail('Choose the running Wadamesh application USB port and finish any pending write or recovery before checking it.');
  const port=state.port,generation=state.generation,pkg=state.pkg,item=state.item,provider=$('provider').value,finished=state.finishedFirmware,link=new SerialLink(port);
  const assertCurrent=()=>{if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.item!==item||$('provider').value!==provider||state.finishedFirmware!==finished||!canVerifyWadameshProfile())fail('The selected radio or firmware changed during the Wadamesh check. No result was retained.');};
  state.wadameshConfigTarget=null;$('wadamesh-live-config').hidden=true;
  notice('Checking the selected application port for a Wadamesh-compatible USB response…');
  let profile;
  try{
    await link.open(115200,{application:true});assertCurrent();
    profile=await readWadameshProfile(new MeshCore(link),assertCurrent);
  }finally{await link.close();}
  assertCurrent();
  if(profile.touch){state.wadameshConfigTarget={port,generation,pkg,item,provider,finished,publicKey:profile.publicKey,maxTxDbm:profile.maxTxDbm};$('wadamesh-live-config').hidden=false;$('wadamesh-config-status').textContent='Choose the settings to review. Nothing has been changed.';void loadWadameshRadioPresets(state.wadameshConfigTarget);}
  progress(1,'A Wadamesh-compatible application responded over USB.');
  notice('A Wadamesh-compatible application responded over USB. The exact TAK release, physical board, running slot and screen are not verified. Check the device screen.'+(profile.touch?' Choose radio settings below if desired.':' Radio configuration is not available for this unreviewed profile.'));
  log('Wadamesh-compatible application profile answered. No settings or firmware were changed.');
  if(profile.touch)$('quick-settings').scrollIntoView?.({behavior:'smooth',block:'start'});
}
const wadameshConfigFields=['wadamesh-config-frequency','wadamesh-config-bandwidth','wadamesh-config-sf','wadamesh-config-cr','wadamesh-config-tx','wadamesh-config-media','wadamesh-config-cross','wadamesh-config-media-frequency','wadamesh-config-media-bandwidth','wadamesh-config-media-sf','wadamesh-config-media-cr','wadamesh-config-media-mode','wadamesh-config-media-preamble'];
const wadameshPresetBandwidths=new Set([62500,125000,250000,500000]);
async function loadWadameshRadioPresets(target){
  $('wadamesh-config-preset').replaceChildren(new Option('Custom','custom'));
  $('wadamesh-config-timezone').textContent=radioPresetLocationHelp;
  $('wadamesh-config-preset-status').textContent='Loading community radio presets… (up to 5 seconds)';
  const loaded=state.radioPresets?{presets:state.radioPresets,warning:state.radioPresetsWarning,source:state.radioPresetsSource}:await loadRadioPresets();
  if(!wadameshConfigTargetCurrent(target))return;
  state.radioPresets=loaded.presets;state.radioPresetsWarning=loaded.warning;state.radioPresetsSource=loaded.source;
  const compatible=loaded.presets.filter(p=>wadameshPresetBandwidths.has(p.bandwidthHz));
  setRadioPresetOptions('wadamesh-config-preset', compatible);
  refreshRadioPresetSuggestions('wadamesh-config-preset', 'wadamesh-config-timezone');
  const omitted=loaded.presets.length-compatible.length;
  $('wadamesh-config-preset-status').textContent=[loaded.source==='live'?'Live community presets from api.meshcore.nz. Confirm the correct settings for your radio and region.':loaded.warning||'Community presets from api.meshcore.nz. Confirm the correct settings for your radio and region.',loaded.source==='live'?loaded.warning:'',omitted?`${omitted} preset${omitted===1?' uses':'s use'} bandwidths unavailable in this form.`:''].filter(Boolean).join(' ');
}
function chooseWadameshRadioPreset(){
  if(state.busy||!wadameshConfigTargetCurrent(state.wadameshConfigTarget))return;
  const preset=state.radioPresets?.find(p=>p.id===$('wadamesh-config-preset').value&&wadameshPresetBandwidths.has(p.bandwidthHz));
  if(!preset)return;
  $('wadamesh-config-primary').checked=true;
  for(const [id,value]of [['frequency',preset.frequencyHz/1e6],['bandwidth',preset.bandwidthHz],['sf',preset.spreadingFactor],['cr',preset.codingRate]])$('wadamesh-config-'+id).value=String(value);
  $('wadamesh-config-preset-status').textContent=[`${preset.title}: radio values filled for review. Nothing has been changed.`,preset.notes,state.radioPresetsSource==='live'?'Live community presets from api.meshcore.nz.':'',state.radioPresetsWarning].filter(Boolean).join(' ');
}
$('wadamesh-config-preset').onchange=chooseWadameshRadioPreset;
for(const id of ['wadamesh-config-frequency','wadamesh-config-bandwidth','wadamesh-config-sf','wadamesh-config-cr'])$(id).addEventListener('input',()=>{$('wadamesh-config-preset').value='custom';});
function wadameshConfigFingerprint(){return JSON.stringify([$('wadamesh-config-primary').checked,...wadameshConfigFields.map(id=>$(id).value)]);}
function selectedWadameshConfig(){
  const number=id=>{const raw=$(id).value.trim();if(!raw)fail('Enter all required settings for the selected radio.');const value=Number(raw);if(!Number.isFinite(value))fail('Enter valid numeric radio settings.');return value;};
  const hz=id=>{const mhz=number(id),value=Math.round(mhz*1e6);if(Math.abs(value/1e6-mhz)>1e-9)fail('Frequency must be a whole number of Hz.');return value;};
  const primary=$('wadamesh-config-primary').checked?{enabled:true,frequencyHz:hz('wadamesh-config-frequency'),bandwidthHz:number('wadamesh-config-bandwidth'),spreadingFactor:number('wadamesh-config-sf'),codingRate:number('wadamesh-config-cr'),preambleSymbols:null,txPowerDbm:$('wadamesh-config-tx').value.trim()?number('wadamesh-config-tx'):null}:null;
  const preset=$('wadamesh-config-media').value,cross=$('wadamesh-config-cross').value;
  const mediaMesh=preset==='custom'?{preset,cross,frequencyHz:hz('wadamesh-config-media-frequency'),bandwidthHz:number('wadamesh-config-media-bandwidth'),spreadingFactor:number('wadamesh-config-media-sf'),codingRate:number('wadamesh-config-media-cr'),mode:$('wadamesh-config-media-mode').value,preambleSymbols:number('wadamesh-config-media-preamble')}:{preset,cross};
  const plan=createPostFlashSettingsPlan({primary,mediaMesh});
  if(!plan.summary)fail('Select radio or MediaMesh settings to change.');
  return plan;
}
function describeWadameshChange(change){
  const radio=value=>`${value.frequencyHz===undefined?value.frequencyMHz:value.frequencyHz/1e6} MHz / ${value.bandwidthHz===undefined?value.bandwidthKHz:value.bandwidthHz/1000} kHz / SF${value.spreadingFactor} / CR4/${value.codingRate}`;
  const media=value=>value.mode==='off'||value.preset==='off'?'Off':`${radio(value)} / ${value.mode==='rx'?'receive only':'receive & transmit'} / preamble ${value.preambleSymbols===0?'auto':value.preambleSymbols}`;
  if(change.setting==='radio')return `Primary radio\nCurrent: ${radio(change.before)}\nNew: ${radio(change.after)}`;
  if(change.setting==='tx')return `TX power\nCurrent: ${change.before} dBm\nNew: ${change.after} dBm`;
  if(change.setting==='radio2')return `MediaMesh\nCurrent: ${media(change.before)}\nNew: ${media(change.after)}`;
  if(change.setting==='cross')return `Crossing\nCurrent: ${change.before}\nNew: ${change.after}`;
  fail('Unsupported Wadamesh setting in the review plan.');
}
async function configureWadamesh(){
  const target=state.wadameshConfigTarget;if(!wadameshConfigTargetCurrent(target))fail('Run Verify and configure on the intended Wadamesh application port first.');
  const plan=selectedWadameshConfig(),fingerprint=wadameshConfigFingerprint(),link=new SerialLink(target.port);
  const isCurrent=()=>wadameshConfigTargetCurrent(target)&&wadameshConfigFingerprint()===fingerprint;
  const assertCurrent=()=>{if(!isCurrent())fail('The selected radio or settings changed. No further settings were sent.');};
  try{
    notice('Checking the selected radio and reviewing supported settings…');
    await link.open(115200,{application:true});assertCurrent();
    const core=new MeshCore(link),profile=await readWadameshProfile(core,assertCurrent);
    if(!profile.touch||profile.publicKey!==target.publicKey)fail('The connected application identity or reviewed profile changed. No settings were sent.');
    const request=async command=>{assertCurrent();const reply=await core.cli(command);assertCurrent();return reply;};
    const prepared=await prepareWadameshConfig(plan,{request,isCurrent,maxTxDbm:profile.maxTxDbm});assertCurrent();
    const skipped=prepared.skipped.map(row=>row.reason),warnings=prepared.warnings||[];
    if(!prepared.changes.length){const message=skipped.length?`No settings changed. ${skipped.join(' ')}`:'The selected settings already match. No changes were sent.';$('wadamesh-config-status').textContent=message;notice(message);return;}
    const changes=prepared.changes.map(describeWadameshChange).join('\n\n');
    const accepted=await confirm('Apply these Wadamesh settings?',changes,[...skipped,...warnings,'The connected application profile answered, but the exact release and physical board are not independently verified. Earlier changes may be saved if a later command fails.'].join(' '),'APPLY SETTINGS',{detailLines:true,primaryAction:true});
    assertCurrent();if(!accepted){$('wadamesh-config-status').textContent='Settings changes cancelled. Nothing was changed.';return;}
    const fresh=await readWadameshProfile(core,assertCurrent);
    if(!fresh.touch||fresh.publicKey!==target.publicKey||fresh.maxTxDbm!==profile.maxTxDbm)fail('The application identity or limits changed. No settings were sent.');
    discardEarlyUsbBackup();
    const result=await applyWadameshConfig(prepared,{request,isCurrent});
    const details=[...result.skipped.map(row=>row.reason),...result.errors.map(row=>row.reason),...(result.warnings||[])];
    const message=result.errors.length?`Settings were not fully confirmed. ${details.join(' ')} Earlier changes may have been saved; nothing will be retried automatically.${result.rebootRequired?' If primary radio settings were saved, restart the radio manually to apply them.':''}`:result.complete?`Selected settings were saved and read back.${result.rebootRequired?' Restart the radio manually to apply primary radio settings.':''}${details.length?' '+details.join(' '):''}`:`Some settings were saved and read back; others were not changed. ${details.join(' ')}${result.rebootRequired?' Restart the radio manually to apply primary radio settings.':''}`;
    $('wadamesh-config-status').textContent=message;notice(message,!!result.errors.length);log(message);
  }finally{await link.close();}
}
$('wadamesh-config-media').onchange=()=>{selectMediaMesh('wadamesh-config-media','wadamesh-config-cross');$('wadamesh-config-cross').disabled=state.busy||$('wadamesh-config-media').value!=='custom';$('wadamesh-config-custom').hidden=$('wadamesh-config-media').value!=='custom';};
$('wadamesh-config-apply').onclick=()=>operation(configureWadamesh);
// These snapshots stay in this tab and belong only to the verified session.
// In particular, channel records contain keys and must never enter logs or DOM.
function syncWadameshManagedControls(){
  const managed=state.wadameshManaged,target=state.wadameshConfigTarget;
  if(managed.target!==target||!wadameshConfigTargetCurrent(target)){
    if(managed.target||managed.channels||managed.contacts||managed.autoadd){
      managed.channels=null;managed.contacts=null;managed.autoadd=null;
      managed.hashtag=null;
      $('wadamesh-manage-channel').replaceChildren(new Option('Read channels first',''));
      $('wadamesh-manage-contact').replaceChildren(new Option('Read contacts first',''));
      for(const id of ['channel-name','channel-secret','contact-name','contact-add-key','contact-add-name','autoadd-hops'])$('wadamesh-manage-'+id).value='';
      $('wadamesh-manage-channels-status').textContent='Read channels to get started.';
      $('wadamesh-manage-contacts-status').textContent='Read contacts to get started.';
      $('wadamesh-manage-autoadd-status').textContent='Read auto-add settings to get started.';
    }
    managed.target=wadameshConfigTargetCurrent(target)?target:null;
  }
  const ready=!!managed.target&&!state.busy,channel=managed.channels?.find(row=>String(row.index)===$('wadamesh-manage-channel').value),contact=managed.contacts?.find(row=>row.publicKey===$('wadamesh-manage-contact').value),auto=managed.autoadd;
  for(const id of ['channels-load','contacts-load','autoadd-load'])$('wadamesh-manage-'+id).disabled=!ready;
  $('wadamesh-manage-channel').disabled=!ready||!managed.channels;
  for(const id of ['channel-name','channel-secret','channel-apply','channel-hashtag'])$('wadamesh-manage-'+id).disabled=!ready||!channel;
  $('wadamesh-manage-channel-remove').disabled=!ready||!channel||(!channel.name&&!channel.hasSecret);
  $('wadamesh-manage-contact').disabled=!ready||!managed.contacts;
  for(const id of ['contact-name','contact-apply'])$('wadamesh-manage-'+id).disabled=!ready||!contact;
  $('wadamesh-manage-contact-remove').disabled=!ready||!contact;
  for(const id of ['contact-add-key','contact-add-name','contact-add-type','contact-add'])$('wadamesh-manage-'+id).disabled=!ready||!managed.contacts;
  for(const id of ['autoadd-mode','autoadd-overwrite','autoadd-apply'])$('wadamesh-manage-'+id).disabled=!ready||!auto;
  for(const id of ['autoadd-chat','autoadd-repeater','autoadd-room','autoadd-sensor'])$('wadamesh-manage-'+id).disabled=!ready||!auto||$('wadamesh-manage-autoadd-mode').value!=='selected';
  $('wadamesh-manage-autoadd-hops').disabled=!ready||!auto||auto.maxHops===null;
}
async function withManagedWadamesh(target,action,isCurrent=()=>true){
  const current=()=>wadameshConfigTargetCurrent(target)&&state.wadameshManaged.target===target&&isCurrent();
  const assertCurrent=()=>{if(!current())fail('The selected radio or settings changed. No further changes were sent.');};
  assertCurrent();const link=new SerialLink(target.port);let result;
  try{
    await link.open(115200,{application:true});assertCurrent();const core=new MeshCore(link);
    const verify=async()=>{const profile=await readWadameshProfile(core,assertCurrent);if(!profile.touch||profile.publicKey!==target.publicKey)fail('The connected application identity or reviewed profile changed. No settings were sent.');return profile;};
    await verify();result=await action(core,{assertCurrent,publicKey:target.publicKey,verify});
  }finally{await link.close();}
  if(!wadameshConfigTargetCurrent(target)||state.wadameshManaged.target!==target)fail('The radio changed while closing the connection. Reconnect and check its settings.');
  return result;
}
function managedTarget(){const target=state.wadameshManaged.target;if(!target||!wadameshConfigTargetCurrent(target))fail('Run Verify and Configure on the intended Wadamesh radio first.');return target;}
function validateManagedName(name,label){if(typeof name!=='string'||!name.trim()||/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u.test(name)||new TextEncoder().encode(name).length>31)fail(`${label} must be 1–31 UTF-8 bytes without control characters.`);}
function selectManagedChannel(){
  const row=state.wadameshManaged.channels?.find(item=>String(item.index)===$('wadamesh-manage-channel').value);
  state.wadameshManaged.hashtag=null;$('wadamesh-manage-channel-name').value=row?.name||'';$('wadamesh-manage-channel-secret').value='';syncWadameshManagedControls();
}
function chooseManagedHashtag(){
  const managed=state.wadameshManaged;if(!wadameshConfigTargetCurrent(managed.target)||state.busy||!managed.channels?.some(row=>String(row.index)===$('wadamesh-manage-channel').value))return;
  const suggestion=hashtagChannel($('wadamesh-manage-channel-name').value);managed.hashtag=suggestion;
  $('wadamesh-manage-channel-name').value=suggestion.name;$('wadamesh-manage-channel-secret').value=suggestion.secretHex;
  $('wadamesh-manage-channels-status').textContent='Hashtag name and key prepared. Review the channel change to save.';
}
function selectManagedContact(){
  const row=state.wadameshManaged.contacts?.find(item=>item.publicKey===$('wadamesh-manage-contact').value);
  $('wadamesh-manage-contact-name').value=row?.name||'';syncWadameshManagedControls();
}
async function loadManagedChannels(){
  const target=managedTarget();$('wadamesh-manage-channels-status').textContent='Reading channels…';
  const rows=await withManagedWadamesh(target,(core,options)=>readChannels(core,options));
  state.wadameshManaged.channels=rows;$('wadamesh-manage-channel').replaceChildren(new Option('Choose a channel',''),...rows.map(row=>new Option(`Channel ${row.index}: ${row.name||'Empty'}`,String(row.index))));
  $('wadamesh-manage-channel-name').value='';$('wadamesh-manage-channel-secret').value='';$('wadamesh-manage-channels-status').textContent=`${rows.length} channels read. Keys are hidden.`;
}
async function applyManagedChannel(){
  const target=managedTarget(),managed=state.wadameshManaged,row=managed.channels?.find(item=>String(item.index)===$('wadamesh-manage-channel').value),name=$('wadamesh-manage-channel-name').value,secretHex=$('wadamesh-manage-channel-secret').value;
  if(!row)fail('Read and choose a channel first.');
  validateManagedName(name,'Channel name');
  if(secretHex&&!/^[0-9a-fA-F]{32}$/.test(secretHex))fail('Channel key must be 32 hexadecimal characters, or blank to keep it.');
  if(!row.name&&!secretHex)fail('A new channel needs a channel key.');
  const current=()=>managed.channels?.includes(row)&&$('wadamesh-manage-channel').value===String(row.index)&&$('wadamesh-manage-channel-name').value===name&&$('wadamesh-manage-channel-secret').value===secretHex;
  await withManagedWadamesh(target,async(core,options)=>{
    const keyAction=secretHex?(managed.hashtag?.name===name&&managed.hashtag.secretHex===secretHex?'Use the derived hashtag key':'Replace with the entered key'):'Keep existing key';
    const warning=['Channel settings affect who can read messages on this channel.',!secretHex&&name!==row.name&&(name.startsWith('#')||row.name.startsWith('#'))?'Renaming keeps the old key; peers deriving a key from the new hashtag may not match.':''].filter(Boolean).join(' ');
    const accepted=await confirm('Save this channel?',`Channel ${row.index}\nCurrent name: ${row.name||'Empty'}\nNew name: ${name}\nKey: ${keyAction}`,warning,'APPLY SETTINGS',{detailLines:true,primaryAction:true});
    options.assertCurrent();if(!accepted)return;
    await options.verify();options.assertCurrent();
    try{const saved=await saveChannel(core,{expected:row,name,secretHex},options);managed.channels=managed.channels.map(item=>item===row?saved:item);const option=Array.from($('wadamesh-manage-channel').options).find(item=>item.value===String(row.index));if(option)option.text=`Channel ${saved.index}: ${saved.name}`;managed.hashtag=null;$('wadamesh-manage-channel-secret').value='';$('wadamesh-manage-channels-status').textContent='Channel saved and verified.';}
    catch(error){managed.channels=null;managed.hashtag=null;$('wadamesh-manage-channel-secret').value='';$('wadamesh-manage-channels-status').textContent='Reload channels before trying again.';throw error;}
  },current);
}
async function removeManagedChannel(){
  const target=managedTarget(),managed=state.wadameshManaged,row=managed.channels?.find(item=>String(item.index)===$('wadamesh-manage-channel').value);
  if(!row||(!row.name&&!row.hasSecret))fail('Choose a saved channel first.');
  const current=()=>managed.channels?.includes(row)&&$('wadamesh-manage-channel').value===String(row.index);
  await withManagedWadamesh(target,async(core,options)=>{
    const accepted=await confirm('Remove this channel?',`Channel ${row.index}: ${row.name||'Unnamed'}`,'This clears the channel and its stored key on this radio. You may lose access until you rejoin.','REMOVE CHANNEL');
    options.assertCurrent();if(!accepted)return;await options.verify();options.assertCurrent();
    try{const saved=await deleteChannel(core,{expected:row},options);managed.channels=managed.channels.map(item=>item===row?saved:item);const option=Array.from($('wadamesh-manage-channel').options).find(item=>item.value===String(row.index));if(option)option.text=`Channel ${saved.index}: Empty`;managed.hashtag=null;$('wadamesh-manage-channel-name').value='';$('wadamesh-manage-channel-secret').value='';$('wadamesh-manage-channels-status').textContent='Channel removed and verified.';}
    catch(error){managed.channels=null;managed.hashtag=null;$('wadamesh-manage-channel-secret').value='';$('wadamesh-manage-channels-status').textContent='Reload channels before trying again.';throw error;}
  },current);
}
async function loadManagedContacts(){
  const target=managedTarget();$('wadamesh-manage-contacts-status').textContent='Reading contacts…';
  const rows=await withManagedWadamesh(target,(core,options)=>readManagedContacts(core,{...options,maxContacts:2000}));
  state.wadameshManaged.contacts=rows;$('wadamesh-manage-contact').replaceChildren(new Option('Choose a contact',''),...rows.map(row=>new Option(`${row.name||'Unnamed'} · ${row.publicKey.slice(0,12)}`,row.publicKey)));
  $('wadamesh-manage-contact-name').value='';$('wadamesh-manage-contacts-status').textContent=`${rows.length} contacts read.`;
}
async function applyManagedContact(){
  const target=managedTarget(),managed=state.wadameshManaged,row=managed.contacts?.find(item=>item.publicKey===$('wadamesh-manage-contact').value),name=$('wadamesh-manage-contact-name').value;
  if(!row)fail('Read and choose a contact first.');
  validateManagedName(name,'Contact name');
  const current=()=>managed.contacts?.includes(row)&&$('wadamesh-manage-contact').value===row.publicKey&&$('wadamesh-manage-contact-name').value===name;
  await withManagedWadamesh(target,async(core,options)=>{
    const accepted=await confirm('Save this contact name?',`Contact: ${row.publicKey.slice(0,12)}\nCurrent: ${row.name||'Unnamed'}\nNew: ${name}`,'The contact’s next advertisement may replace this name.','APPLY SETTINGS',{detailLines:true,primaryAction:true});
    options.assertCurrent();if(!accepted)return;
    await options.verify();options.assertCurrent();
    try{const saved=await renameManagedContact(core,{...options,maxContacts:2000,contact:row,name});managed.contacts=managed.contacts.map(item=>item===row?saved:item);const option=Array.from($('wadamesh-manage-contact').options).find(item=>item.value===row.publicKey);if(option)option.text=`${saved.name||'Unnamed'} · ${saved.publicKey.slice(0,12)}`;$('wadamesh-manage-contacts-status').textContent='Contact name saved and verified.';}
    catch(error){managed.contacts=null;$('wadamesh-manage-contacts-status').textContent='Reload contacts before trying again.';throw error;}
  },current);
}
async function addManagedContactFromForm(){
  const target=managedTarget(),managed=state.wadameshManaged,rows=managed.contacts;
  const key=$('wadamesh-manage-contact-add-key').value.trim(),name=$('wadamesh-manage-contact-add-name').value,typeValue=$('wadamesh-manage-contact-add-type').value,type=Number(typeValue);
  if(!rows)fail('Read contacts before adding one.');validateManagedName(name,'Contact name');
  if(!/^[a-f0-9]{64}$/i.test(key)||/^0{64}$/.test(key)||key.toLowerCase()===target.publicKey.toLowerCase())fail('Enter the full public key of another node.');
  if(!['1','2','3','4'].includes(typeValue))fail('Choose a contact type.');
  if(rows.some(row=>row.publicKey===key.toLowerCase()))fail('This contact is already present.');
  const typeName={'1':'Chat user','2':'Repeater','3':'Room server','4':'Sensor'}[typeValue];
  const current=()=>managed.contacts===rows&&$('wadamesh-manage-contact-add-key').value.trim()===key&&$('wadamesh-manage-contact-add-name').value===name&&$('wadamesh-manage-contact-add-type').value===typeValue;
  await withManagedWadamesh(target,async(core,options)=>{
    const accepted=await confirm('Add this contact?',`Name: ${name}\nType: ${typeName}\nPublic key: ${key}`,'Check the public key and type before adding.','APPLY SETTINGS',{detailLines:true,primaryAction:true});
    options.assertCurrent();if(!accepted)return;await options.verify();options.assertCurrent();
    try{const saved=await addManagedContact(core,{...options,maxContacts:2000,contactPublicKey:key,name,type});managed.contacts=[...rows,saved];$('wadamesh-manage-contact').replaceChildren(new Option('Choose a contact',''),...managed.contacts.map(item=>new Option(`${item.name||'Unnamed'} · ${item.publicKey.slice(0,12)}`,item.publicKey)));$('wadamesh-manage-contact').value=saved.publicKey;$('wadamesh-manage-contact-name').value=saved.name;$('wadamesh-manage-contact-add-key').value='';$('wadamesh-manage-contact-add-name').value='';$('wadamesh-manage-contacts-status').textContent='Contact added and verified.';}
    catch(error){managed.contacts=null;$('wadamesh-manage-contacts-status').textContent='Reload contacts before trying again.';throw error;}
  },current);
}
async function removeManagedContactFromForm(){
  const target=managedTarget(),managed=state.wadameshManaged,row=managed.contacts?.find(item=>item.publicKey===$('wadamesh-manage-contact').value);
  if(!row)fail('Read and choose a contact first.');
  const current=()=>managed.contacts?.includes(row)&&$('wadamesh-manage-contact').value===row.publicKey;
  await withManagedWadamesh(target,async(core,options)=>{
    const accepted=await confirm('Remove this contact?',`Contact: ${row.name||'Unnamed'}\nPublic key: ${row.publicKey}`,'This also deletes the contact’s associated stored data and removes its chat thread. Restoring a contact backup may not recover that data.','REMOVE CONTACT',{detailLines:true});
    options.assertCurrent();if(!accepted)return;await options.verify();options.assertCurrent();
    try{await removeManagedContact(core,{...options,maxContacts:2000,contact:row});managed.contacts=managed.contacts.filter(item=>item!==row);$('wadamesh-manage-contact').replaceChildren(new Option('Choose a contact',''),...managed.contacts.map(item=>new Option(`${item.name||'Unnamed'} · ${item.publicKey.slice(0,12)}`,item.publicKey)));$('wadamesh-manage-contact-name').value='';$('wadamesh-manage-contacts-status').textContent='Contact removed and verified.';}
    catch(error){managed.contacts=null;$('wadamesh-manage-contacts-status').textContent='Reload contacts before trying again.';throw error;}
  },current);
}
function showManagedAutoAdd(auto){
  $('wadamesh-manage-autoadd-mode').value=auto.manual?'selected':'all';
  for(const field of ['chat','repeater','room','sensor','overwrite'])$('wadamesh-manage-autoadd-'+field).checked=auto[field];
  $('wadamesh-manage-autoadd-hops').value=auto.maxHops===null?'':String(auto.maxHops);
}
async function loadManagedAutoAdd(){
  const target=managedTarget();$('wadamesh-manage-autoadd-status').textContent='Reading auto-add settings…';
  const auto=await withManagedWadamesh(target,(core,options)=>readAutoAdd(core,options));state.wadameshManaged.autoadd=auto;showManagedAutoAdd(auto);
  $('wadamesh-manage-autoadd-status').textContent=auto.maxHops===null?'Auto-add settings read. This firmware did not report a hop limit.':'Auto-add settings read.';
}
function managedAutoAddChoice(auto){
  const mode=$('wadamesh-manage-autoadd-mode').value;if(!['all','selected'].includes(mode))fail('Choose an auto-add mode.');
  const fields=Object.fromEntries(['chat','repeater','room','sensor','overwrite'].map(field=>[field,$('wadamesh-manage-autoadd-'+field).checked]));
  const raw=$('wadamesh-manage-autoadd-hops').value.trim(),maxHops=auto.maxHops===null?null:raw===''?NaN:Number(raw);
  if(maxHops!==null&&(!Number.isInteger(maxHops)||maxHops<0||maxHops>64))fail('Maximum hops must be between 0 and 64.');
  return {manual:mode==='selected',...fields,maxHops};
}
async function applyManagedAutoAdd(){
  const target=managedTarget(),managed=state.wadameshManaged,auto=managed.autoadd;if(!auto)fail('Read auto-add settings first.');
  const choice=managedAutoAddChoice(auto),fingerprint=JSON.stringify(choice),current=()=>managed.autoadd===auto&&JSON.stringify(managedAutoAddChoice(auto))===fingerprint;
  const types=['chat','repeater','room','sensor'].filter(field=>choice[field]).join(', ')||'none';
  const hops=choice.maxHops===null?'Unchanged':choice.maxHops===0?'Unlimited':choice.maxHops===1?'Direct only':`Up to ${choice.maxHops-1} hops`;
  await withManagedWadamesh(target,async(core,options)=>{
    const accepted=await confirm('Save auto-add settings?',`Add contacts: ${choice.manual?'Selected types ('+types+')':'All types'}\nWhen full: ${choice.overwrite?'Replace oldest non-favorite':'Do not replace'}\nMaximum hops: ${hops}`,'Some changes may be saved if a later setting fails.','APPLY SETTINGS',{detailLines:true,primaryAction:true});
    options.assertCurrent();if(!accepted)return;
    await options.verify();options.assertCurrent();
    try{const saved=await saveAutoAdd(core,{expected:auto,...choice},options);managed.autoadd=saved;showManagedAutoAdd(saved);$('wadamesh-manage-autoadd-status').textContent='Auto-add settings saved and verified.';}
    catch(error){managed.autoadd=null;$('wadamesh-manage-autoadd-status').textContent='Reload auto-add settings before trying again.';throw error;}
  },current);
}
$('wadamesh-manage-channel').onchange=selectManagedChannel;
$('wadamesh-manage-contact').onchange=selectManagedContact;
$('wadamesh-manage-autoadd-mode').onchange=syncWadameshManagedControls;
$('wadamesh-manage-channel-name').addEventListener('input',()=>{const managed=state.wadameshManaged;if(managed.hashtag&&$('wadamesh-manage-channel-name').value!==managed.hashtag.name){if($('wadamesh-manage-channel-secret').value===managed.hashtag.secretHex)$('wadamesh-manage-channel-secret').value='';managed.hashtag=null;}});
$('wadamesh-manage-channel-secret').addEventListener('input',()=>{state.wadameshManaged.hashtag=null;});
$('wadamesh-manage-channel-hashtag').onclick=()=>{try{chooseManagedHashtag();}catch(error){notice(error.message||String(error),true);}};
for(const [id,handler] of [['channels-load',loadManagedChannels],['channel-apply',applyManagedChannel],['channel-remove',removeManagedChannel],['contacts-load',loadManagedContacts],['contact-apply',applyManagedContact],['contact-add',addManagedContactFromForm],['contact-remove',removeManagedContactFromForm],['autoadd-load',loadManagedAutoAdd],['autoadd-apply',applyManagedAutoAdd]])$('wadamesh-manage-'+id).onclick=()=>operation(()=>{
  if(!id.endsWith('-load'))discardEarlyUsbBackup();
  return handler();
});
async function verifyApplication({automaticApproval=null,automaticReconnect=false}={}) {
  if(!state.verification&&wadameshSelected())return verifyWadameshProfile();
  const expected=state.verification;if(!expected)fail('No flashed application is awaiting verification.');
  if(state.esp||state.plan?.written)fail('Finish the pending ESP32 session/reset before verifying the running application.');
  if($('already-bootloader').checked)fail('Choose the running application interface, not ROM/DFU, before verifying startup.');
  state.autoVerifyAttempt={expected,port:state.knownApplicationPort?.port||null};
  if(state.migration||state.recovery||state.espRecovery||dfuIds.has(portId(state.port)))fail('Finish any pending write recovery and choose the running application interface, not ROM/DFU.');
  if(expected.startupAdvice)notice('Checking the new application. '+expected.startupAdvice);
  await closeEsp();const port=state.port,generation=state.generation,link=new SerialLink(port),slotBinding=JSON.stringify(expected.espSlot??null);let device,version,layout,legacyLayout=false,mergedRestoreNote='';
  const assertCurrent=()=>{if(state.port!==port||state.generation!==generation||state.verification!==expected)fail('Application port changed during verification.');if(JSON.stringify(expected.espSlot??null)!==slotBinding)fail('Single-slot verification target changed during verification.');};
  const openingProgress=!port||automaticApproval||automaticReconnect?null:applicationDetectionProgress(assertCurrent);
  const openTimeoutMs=30000;
  let lastRetrySecond=-1;
  const retryOpen=(openingProgress||automaticReconnect&&pendingMergedCompanionRestore(expected))&&{
    assertCurrent,timeoutMs:openTimeoutMs,
    onRetry:(_attempt,_total,elapsedMs)=>{
      const elapsedSeconds=Math.floor(elapsedMs/1000);
      if(elapsedSeconds===lastRetrySecond)return;
      lastRetrySecond=elapsedSeconds;
      openingProgress?.onProgress({stage:'opening',elapsedSeconds,timeoutSeconds:openTimeoutMs/1000});
    }
  };
  try {
    try{
      await openApplicationLink(link,port,generation,retryOpen).finally(()=>openingProgress?.finish());
      assertCurrent();device=await readApplication(link,{verification:expected});
    }
    catch(error){
      // Only read-only startup readiness may be retried. Never retry an access
      // denial, a reset/write, or a responding application's failed proof.
      if(readinessError(error))error.applicationNotReady=true;
      throw error;
    }
    if(isMeshtastic(device))fail('Meshtastic is still running on this port. MeshCore application startup is not verified.');
    if(isBootloaderInfo(device))fail('Only bootloader information is available. MeshCore application startup is not verified.');
    const reportedRole=device.catalogRole||(device.role==='companion'||device.companionTerminal?'companion':null);
    if(expected.catalogRole&&reportedRole&&expected.catalogRole!==reportedRole){
      const labels={repeater:'Repeater',roomServer:'Room Server',sensor:'Sensor',companion:'Companion',companionFull:'Full Companion',companionUsb:'USB Companion',companionBle:'BLE Companion'};
      fail(`The selected firmware is ${labels[expected.catalogRole]||expected.catalogRole}. The connected radio reports ${labels[reportedRole]||reportedRole}. Check the selected build and application port, then verify again.`);
    }
    if(expected.role&&expected.role!==device.role)fail('Running MeshCore interface does not match the selected firmware role.');if(expected.publicKey&&device.publicKey!==expected.publicKey)fail('Running application public identity differs from the pre-flash node. Startup verification failed.');
    if(expected.trialImageHash){
      const slots=await readBootSlots(command=>bootSlotCommand(link,device,command));
      assertCurrent();
      if(slots?.active!=='A'||slots.A!==expected.trialImageHash.slice(0,8))
        fail(slots?.active==='B'&&slots.B===expected.trialImageHash.slice(0,8)
          ?'The radio is still checking the new firmware. Reconnect in a moment.'
          :'The radio has not confirmed the new firmware. The previous version may be running.');
    }
    if(!verificationModelMatches(expected,device))fail('Running application model differs from the pre-flash device.');
    if(['rak4631','rak3401'].includes(expected.family)&&rakFamily(device.model)!==expected.family)fail('Running protected board family does not match the flashed payload.');
    const mc=device.role==='companion'?new MeshCore(link):null,legacyCompanion=!!mc&&Number.isInteger(device.protocol)&&device.protocol<14;
    const unsupported=(reply,command)=>cleanCliReply(reply,command)==='Unknown command';
    let versionFallback=false;
    version=mc?(legacyCompanion?device.version:await mc.cli('version')):await link.command('ver',700);
    assertCurrent();
    if(mc&&!legacyCompanion&&unsupported(version,'version')){versionFallback=true;version=await mc.cli('ver');assertCurrent();}
    if(mc&&!legacyCompanion&&!/^(?:(?:Companion|MeshCore)[ \t]+)?v?\d+\.\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._+-]+)?(?:[ \t]+\([^\r\n]*\))?$/i.test(cleanCliReply(version,versionFallback?'ver':'version')))fail('Running firmware version does not match the verified payload.');
    if(expected.version||versionFallback){const numeric=value=>/\bv?(\d+\.\d+\.\d+(?:\.\d+)?)/i.exec(value||'')?.[1]?.replace(/(?:\.0)+$/,''),actual=numeric(version),wanted=numeric(expected.version);if(!actual||!wanted||actual!==wanted)fail('Running firmware version does not match the verified payload.');}
    if(state.port!==port||state.generation!==generation||state.verification!==expected)fail('Application port changed during verification.');
    if(expected.architecture==='esp32'){
      const required=expected.requiresStorageLayout===true||!!automaticApproval||!!state.migrationApproval||!!state.migration;
      legacyLayout=legacyCompanion;
      if(!legacyLayout){const reply=mc?await mc.cli('get storage.layout'):await link.command('get storage.layout',700);assertCurrent();if(unsupported(reply,'get storage.layout'))legacyLayout=true;else layout=reply;}
      if((required&&legacyLayout)||(!legacyLayout&&(!/\bint:esp32=\d+K\b/i.test(layout)||commonCliReplyState(layout,'get storage.layout').state!=='complete')))fail('Application answered, but storage-layout verification is unavailable or invalid. Flash transfer is verified; application verification remains incomplete.'+(postFlashSettingsStatus()?' '+postFlashSettingsStatus():''));
      if(expected.espSlot){
        const target=expected.espSlot,unverified='Flash transfer is verified, but single-slot application startup remains unverified. No post-flash settings were sent.';
        if(!['a','b'].includes(target.selection)||typeof target.label!=='string'||!/^[A-Za-z0-9_.-]{1,16}$/.test(target.label)||['unknown','missing'].includes(target.label)||!Number.isSafeInteger(target.offset)||target.offset<0x10000||target.offset%0x10000||!Number.isSafeInteger(target.size)||target.size<=0||target.size%4096)fail('The inspected single-slot identity is missing or invalid. '+unverified);
        if(legacyCompanion)fail('This older Companion cannot report the running application slot through the supported USB CLI. '+unverified);
        // Version/model alone cannot prove which slot booted: a bootloader can
        // fall back to the untouched slot containing the same firmware version.
        const reply=mc?await mc.cli('get boot.slot'):await link.command('get boot.slot',700);assertCurrent();
        const boot=/^running=([A-Za-z0-9_.-]{1,16}) next=([A-Za-z0-9_.-]{1,16}) app0=(missing|[1-9]\d{0,8}K) app1=(missing|[1-9]\d{0,8}K)$/.exec(cleanCliReply(reply,'get boot.slot'));
        if(!boot)fail('The firmware does not provide a valid get boot.slot reply to identify the running application. '+unverified);
        if(boot[1]!==target.label)fail(`The radio is running ${boot[1]}, not the written slot ${target.selection.toUpperCase()} (${target.label}). `+unverified);
        const capacity=boot[target.selection==='a'?3:4];
        if(capacity!==`${target.size/1024}K`)fail('The running firmware reports a different application-slot layout from the inspected radio. '+unverified);
      }
    }
    assertCurrent();
    const merged=pendingMergedCompanionRestore(expected);
    let mergedChipVerified=false;
    if(merged){
      const mac=mc&&await mc.cli(MERGED_COMPANION_MAC_COMMAND).then(mergedCompanionMac,()=>null);
      assertCurrent();
      if((mac&&mac!==merged.mac)||applicationBoard(device).hardware!==merged.hardware)fail('The connected application is on a different chip or board. Choose the flashed Companion before restoring its settings.');
      state.mergedCompanionRestore=null;
      if(!mac){
        mergedRestoreNote='The chip identity for automatic restore could not be confirmed. Extract meshcore-settings.json from the downloaded backup and use it in Backup & restore on the intended radio.';
      }else{
        mergedChipVerified=true;
        const payload=mergedCompanionBackup(merged.archive,merged.publicKey);
        const guarded={};
        for(const method of ['command','read','write'])guarded[method]=async(...args)=>{assertCurrent();const value=await link[method](...args);assertCurrent();return value;};
        try{
          const restored=await new MeshCore(guarded).restore(merged.archive,{replaceIdentity:payload.publicKey!==device.publicKey,expectedTargetPublicKey:device.publicKey},progress);
          device.publicKey=payload.publicKey;
          mergedRestoreNote='The saved identity and supported settings were restored. '+(restored.warnings||[]).join(' ');
        }catch(error){
          assertCurrent();
          log(`Merged install settings restore stopped: ${error.message}`);
          mergedRestoreNote='Some settings may have been restored. Check the operation log and keep the downloaded backup to finish manually.';
        }
      }
    }
    if(!merged||mergedChipVerified){
      await applyQueuedRadioSettings(link,device,expected,port,generation,mc,automaticApproval);
      assertCurrent();
      if(port&&!automaticApproval)await checkConnectedRadioClock(link,device,{synchronize:true,assertCurrent});
    }
    assertCurrent();
  }finally{await link.close();}
  assertCurrent();
  if(automaticApproval&&state.migrationApproval!==automaticApproval)fail('Automatic continuation was stopped; startup verification remains available manually.');
  clearVerification();state.handoff=false;state.backupApproved=null;$('already-bootloader').checked=false;
  const backup=state.bootloaderBackup;
  if(backup?.phase==='verify'&&backup.applicationSha===expected.sha256&&backup.applicationName===expected.name&&
    backup.hardware===expected.hardware&&device.role==='companion'&&
    canonicalHardware(applicationBoard(device).hardware||'')===backup.hardware&&/^[a-f0-9]{64}$/.test(device.publicKey||'')){
    saveBootloaderBackup({...backup,phase:'restore',targetPublicKey:device.publicKey});
  }
  state.finishedFirmware={sha256:expected.sha256,name:expected.name||state.pkg?.name,verified:true,...(legacyLayout?{layoutVerified:false}:{}),...(expected.completionAdvice?{completionAdvice:expected.completionAdvice}:{})};
  markFlashResultStartupVerified(expected);
  if(mergedRestoreNote){
    $('backup-summary').textContent=mergedRestoreNote;
    log(mergedRestoreNote);
    if($('flash-progress-dialog').open){$('flash-progress-advice').textContent=mergedRestoreNote;$('flash-progress-advice').hidden=false;}
  }
  if(state.postFlashSettingsResult?.sha256===expected.sha256&&$('flash-progress-dialog').open){$('flash-progress-advice').textContent=[postFlashSettingsStatus(),expected.completionAdvice].filter(Boolean).join(' ');$('flash-progress-advice').hidden=false;}
  if(state.postFlashSettingsResult?.sha256===expected.sha256&&!state.postFlashSettingsResult.complete&&$('flash-progress-dialog').open){$('flash-progress-title').textContent='DONE — settings need attention';$('flash-progress-stage').textContent='Firmware startup verified. Some selected settings were not applied or verified.';}
  progress(1,`Application startup verified.${layout?' Storage layout confirmed.':legacyLayout?' Legacy firmware does not expose storage-layout verification.':''} No further flashing is required.`);
  refreshFirmwareWarnings();updateFirmwareSelectionSummary();
  notice(`Application startup verified: ${device.name||device.model||device.role}. ${layout?'Storage layout answered. ':legacyLayout?'Storage layout is not supported by this firmware and was not verified. ':''}${postFlashSettingsStatus()} ${expected.postFlashSettingsSummary&&!state.postFlashSettingsResult&&!state.postFlashSettingsApproval?'The page was reloaded; no post-flash settings were authorized or applied. Choose settings again for a new operation. ':''}${mergedRestoreNote||(automaticApproval?(expected.publicKey?'Pre-flash public identity matches.':'No pre-flash public identity was available; physical device identity could not be independently verified.'):automaticReconnect?'Previously authorized application port reused; the expected public identity matches.':'Physical USB serial is not exposed by Web Serial; the port was explicitly reselected.')}`);log(version);
  if(!automaticApproval&&!automaticReconnect)$(canRestoreBootloaderBackup()?'bootloader-backup':'quick-settings').scrollIntoView?.({behavior:'smooth',block:'start'});
}
function invalidateFirmwareSelection() {
  resetFontEditor();
  // Invalidate before fetch, file I/O or validation can fail. A failed attempt
  // to replace an image must never leave the preceding write plan usable.
  revokeMigrationAutomation('Automatic migration approval revoked because the selected firmware changed.');
  state.finishedFirmware=null;
  forgetWirelessUpdate();
  state.wifiCompanionUpdate=null;
  state.wifiCompanionExpansion=null;
  state.radioDefaults=null;state.postFlashSettingsApproval=null;state.postFlashSettingsResult=null;fillRadioDefaults(null);
  $('radio-preset').value='custom';
  for(const [id,value]of [['preset','unchanged'],['cross','unchanged'],['frequency','911.150'],['bandwidth','250000'],['sf','7'],['cr','5'],['mode','rxtx'],['preamble','0']])$('media-mesh-'+id).value=value;
  state.nrfPrepareResume=null;
  state.localFirmware=null;
  state.customFirmwareSource=null;
  state.expansionInspection=null;
  if(!state.skipBackupForOperation)$('skip-backup').checked=false;
  state.pkg=null;state.plan=null;state.item=null;state.archive=null;state.archiveContext=null;state.loadedRecovery=null;state.directory=null;state.backupApproved=null;state.generation++;
  $('image-name').textContent='No image loaded';$('image-kind').textContent='—';$('image-size').textContent='—';$('image-sha').textContent='';$('image-warning').textContent='';
  for(const id of ['expert-fields','archive-picker'])$(id).hidden=true;
  $('erase-source').replaceChildren();
}
async function clearFirmwareSelection({catalogChange=false}={}) {
  // Browsing builds invalidates a prepared image but does not reconnect
  // the device. Keep a live report so a different target can veto the ZIP.
  const loader=catalogChange?currentLoader():null;
  state.dfuPreset = null;
  invalidateFirmwareSelection();
  if(loader)loader.generation=state.generation;
  await closeEsp();
}
function customInstallModeSyncAllowed(){return !installModeLocked()&&!continuingDeviceFlow()&&!state.flashProgress;}
function updateFirmwareInspection(){
  const pkg=state.pkg,box=$('firmware-inspection');
  // This panel describes the combined USB image. Bluetooth sends only the
  // bootloader, with its board and version shown beside the update action.
  const bluetooth=!!loadedBluetoothBootloader()?.board;
  $('image-warning').hidden=bluetooth;
  box.hidden=!pkg||bluetooth;
  if(box.hidden)return;
  const chip=({0:'ESP32',2:'ESP32-S2',5:'ESP32-C3',9:'ESP32-S3',13:'ESP32-C6'})[pkg.chipId]||'ESP32';
  const address=value=>'0x'+value.toString(16),plan=state.plan&&state.plan.sha256===pkg.sha256&&Array.isArray(state.plan.addresses)&&state.plan.addresses.length&&state.plan.addresses.every(Number.isInteger)?state.plan:null;
  let title=pkg.kind,detail='';
  if(pkg.architecture==='esp32'){
    title=`${pkg.merged?'Full install':pkg.expert?'ESP component':'Application update'} · ${chip}`;
    if(pkg.expert)detail='The file does not prove a safe write address. Enter the documented component offset below; expansion is not attempted for components.';
    else if(pkg.merged)detail=`Detected write offset ${address(pkg.flashOffset??0)}. Includes bootloader and partition table; no expansion bridge is needed. Erasing settings still requires confirmation.`;
    else if(plan?.needed&&!plan.verified)detail=`Partition expansion required. A verified USB bridge runs first at ${plan.addresses.map(address).join(', ')}; final application offsets are checked after expansion. Nothing is written until you approve.`;
    else if(plan)detail=`Application write offsets: ${plan.addresses.map(address).join(', ')}. ${plan.verified?'Partition expansion verified.':'Fits the existing partitions; no expansion needed.'}`;
    else if(state.expansionInspection?.sha256===pkg.sha256)detail='Partition expansion required. A compatible, verified USB migration package must be found before this application can be written. No write plan is authorized yet.';
    else detail='Application offsets and partition fit will be read from the connected radio, not guessed from the filename. Expansion is checked automatically during preparation.';
  }else if(pkg.architecture==='nrf52')detail='Serial DFU ZIP detected. The bootloader handles the write addresses; ESP32 partition expansion does not apply.';
  else detail='UF2 target addresses are carried inside the file. Review the compatible hardware before continuing.';
  $('firmware-inspection-summary').textContent=title;
  $('firmware-inspection-layout').textContent=detail;
  const check=firmwareBoardAssessment(pkg),board=$('firmware-inspection-board');
  const matches=check.status==='match',mismatch=check.status==='mismatch';
  board.textContent=`${matches?'Board identity matches':mismatch?'Board mismatch':'Board not verified'}: ${check.reason}${check.requiresOverride?' You can continue after acknowledging the warning.':''}`;
  box.classList.toggle('board-match',matches);
  box.classList.toggle('board-mismatch',mismatch);
  box.classList.toggle('board-warning',!matches&&!mismatch);
}
async function customFirmwarePlannerName(pkg){
  const generation=state.generation;
  state.expansionInspection={sha256:pkg.sha256,needed:true};updateFirmwareInspection();
  progress(0,'Partition expansion is required. Checking this file against published firmware hashes…');
  let source;
  try{source=await resolveCustomFirmwareName(pkg,state.items);}catch(error){
    if(state.pkg!==pkg||state.generation!==generation)fail('Firmware or radio selection changed during custom image inspection.');
    if(/immutable|bytes.*changed|ambiguous|invalid.*(?:catalog|index)/i.test(error.message||''))throw error;
    // The native helper can still validate a correctly named release or an
    // exact supplied package if the optional public mirror is unavailable.
    log(`Custom firmware source lookup: ${error.message||String(error)}`);return pkg.name;
  }
  if(state.pkg!==pkg||state.generation!==generation)fail('Firmware or radio selection changed during custom image inspection.');
  state.customFirmwareSource=source;
  if(source&&source.name!==pkg.name)log(`Custom file matches published firmware ${source.name} by its complete SHA-256. Original file bytes are unchanged.`);
  return source?.name||pkg.name;
}
async function loadFirmware(name, bytes, item = null,{allowModeSync=true}={}) {
  // Capture before invalidation clears a written plan or revokes automation.
  // Reloading a pending flow's original image must not reinterpret its mode.
  const syncCustomMode=allowModeSync!==false&&customInstallModeSyncAllowed();
  const preserveMeshtasticInstall=state.installMode==='install'&&(isMeshtasticMigration()||installModeSource?.kind==='meshtastic');
  const local=!item?.name;
  await clearFirmwareSelection();
  const exact=item?.name===name?item:state.items.find(i=>i.hardware===$('hardware').value&&i.name===name),hints=item||exact||state.items.find(i=>i.hardware===$('hardware').value);
  // Board-wide erase/bootloader hints may be reused for a custom file, never
  // the first catalog entry's unrelated role, variant, version or provider.
  const bootloaderInfo=hints?.bootloaderInfo&&new URL(hints.bootloaderInfo.url).pathname.split('/').pop()===name?hints.bootloaderInfo:null;
  item=exact|| (hints?{hardware:hints.hardware,erase:hints.erase||[],bootloader:hints.bootloader||[],...(bootloaderInfo?{bootloaderInfo}:{})}:null);
  const expected=$('expected-sha').value.trim().toLowerCase();
  if(expected&&(!/^[a-f0-9]{64}$/.test(expected)||expected!==hash(bytes)))fail('Published SHA-256 does not match the selected bytes.');
  $('image-name').textContent = 'No image loaded'; $('image-kind').textContent = '—'; $('image-size').textContent = '—'; $('image-sha').textContent = ''; $('expert-fields').hidden = true;
  if (/\.zip$/i.test(name)) {
    const entries = checkedZip(bytes,{maxEntries:8192,maxExpanded:512<<20,directoryOnly:true});
    const dfuInventory=entries.length===3||(entries.length===4&&entries.some(e=>e.name==='FONT-LICENSE.txt'));
    if (!entries.some(e=>e.name==='manifest.json') || !dfuInventory) {
      const candidates=entries.filter(e=>/\.(?:bin|zip|uf2)$/i.test(e.name) && e.length>0 && e.length<(32<<20));
      if (!candidates.length) fail('No firmware images in this release archive.');
      state.archive=bytes;state.archiveContext={...(item?{hardware:item.hardware,erase:item.erase||[],bootloader:item.bootloader||[]}:{}),allowModeSync:syncCustomMode}; $('archive-entry').replaceChildren(...candidates.map(e=>new Option(e.name,e.name))); $('archive-picker').hidden=false;
      revealPanel('custom-firmware');
      notice('Release ZIP indexed without expanding every board. Select the exact image for your board.'); return;
    }
  }
  const pkg = inspectFirmware(name,bytes);
  state.radioDefaults={name,bytes:bytes.slice(),sourceSha256:hash(bytes),verifiedSourceSha256:expected||null,inspection:null,appliedSettings:null,dirty:false,provenance:null};
  if(pkg.architecture==='nrf52'&&pkg.kind==='application'&&!pkg.destructive){
    try{state.radioDefaults.fontInfo=displayFontInfo(pkg);}
    catch(error){state.radioDefaults.fontError=error.message;}
  }
  if(local)state.localFirmware={bytes:state.radioDefaults.bytes,bluetoothItem:localBluetoothItem(pkg,$('hardware').value)};
  state.pkg = pkg;state.item=item;state.backupApproved=null; $('image-name').textContent = pkg.name; $('image-kind').textContent = pkg.kind; $('image-size').textContent = size(bytes.length); $('image-sha').textContent = pkg.sha256;refreshFirmwareWarnings();
  let customModeNotice='';
  if(syncCustomMode&&(!exact||$('provider').value==='Custom')&&customInstallModeSyncAllowed()&&pkg.architecture==='esp32'&&!pkg.expert&&((pkg.merged===true&&pkg.kind==='Merged install')||(pkg.merged===false&&pkg.kind==='Application update'&&!preserveMeshtasticInstall))){
    // Validated bytes, not the filename, decide a fresh custom image's mode.
    // This changes only the display/filter; final erase/write consent remains.
    state.installMode=pkg.merged?'install':'update';installModeSource={kind:'manual',port:state.port};syncInstallMode();filterCatalog();
    customModeNotice=pkg.merged?'Merged install loaded. Erase & new install selected; identity and settings are erased only after confirmation. No device data has been written.':'Application-only update loaded. Update selected; no whole-chip erase will be performed. No device data has been written.';
  }
  if(pkg.architecture==='nrf52') showEraseSources(item?.erase||state.recovery?.eraseUrls||[]);
  if(pkg.architecture==='nrf52'&&$('transport-mode').value!=='auto')$('transport-mode').value='nrf52';
  $('expert-fields').hidden = !pkg.expert;
  updateFirmwareSelectionSummary({item});
  progress(0,'Image validated locally. Inspect the device before confirmation.'); notice(customModeNotice||'Firmware loaded. No device data has been written.');
}
function showEraseSources(urls) {
  const choices=urls.map(url=>new Option(new URL(url).pathname.split('/').pop(),url));
  if(!choices.length){
    const unavailable=new Option('No published erase ZIP for this build','');
    unavailable.disabled=true;choices.push(unavailable);
  }
  $('erase-source').replaceChildren(...choices);
}
function options(id, values, placeholder) {
  const select = $(id), prior = select.value;
  if(id==='provider')values=[...values,'Custom'];
  // Keep an explicit older-version choice visible even when the selected
  // board/role has no matching build. Never silently substitute another image.
  if(id==='version'&&state.manualSelections.version)values=[...values,state.manualSelections.version];
  // Keep a detected target visible when the selected provider offers it.
  // A provider with no build for that target must not offer it as a choice.
  if(id==='hardware'&&state.detectedHardware&&(!$('provider').value||$('provider').value==='Custom'||state.items.some(item=>item.provider===$('provider').value&&item.hardware===state.detectedHardware))&&(!catalogArchitecture()||catalogHardwareAllowed(state.detectedHardware)))values=[...values,state.detectedHardware];
  const choices=Array.from(new Set(values)).filter(Boolean).sort(id==='version'?compareVersions:undefined);
  const previewChoices=id==='version'?choices.filter(isPreviewVersion):[];
  const options=choices.filter(value=>!previewChoices.includes(value)).map(v=>new Option(id==='provider'&&v==='MeshCore'?'MeshCore (stock)':id==='provider'&&v==='Custom'?'Custom firmware':id==='role'&&isWadamesh($('provider').value)&&v==='gui'?'Standalone (GUI)':v,v));
  if(previewChoices.length){
    const previews=document.createElement('optgroup');previews.label='Previews';
    previews.append(...previewChoices.map(value=>new Option(value.replace(/^v/, '').replace('-preview.', ' Preview '),value)));
    options.splice(1,0,previews);
  }
  select.replaceChildren(new Option(placeholder,''),...options);
  if ([...select.options].some(o => o.value === prior)) select.value = prior;
}
// The chip family and installed-loader hints narrow choices, never prove the
// physical board or authorize a write. A proposed file is not device evidence.
function currentEspChipInfo(){const evidence=state.espChipFilter;return state.port&&evidence?.port===state.port&&evidence.usbId===portId(state.port)?evidence.info:null;}
function rememberEspChipInfo(port,info){if(state.port!==port)return;state.espChipFilter={port,usbId:portId(port),info:Object.freeze({...info})};$('show-all-esp').checked=false;}
function canInspectEspChip(){return !!state.port&&!state.pkg&&!state.plan&&!state.esp&&!state.chipInspection&&!state.flashProgress&&!state.finishedFirmware&&!continuingDeviceFlow()&&!state.handoff&&!isBootloaderInfo()&&catalogArchitecture()!=='nrf52';}
async function inspectSelectedEspChip(){
  if(!canInspectEspChip())fail('Read the chip before loading firmware, with no pending handoff, write or verification. Nothing was reset.');
  const port=state.port,generation=state.generation,transport=$('transport-mode').value;
  const choice=chooseConnection({usbInfo:port.getInfo()||{},device:state.device,alreadyBootloader:$('already-bootloader').checked});
  const native=['303a:1001','303a:0002','2886:0059'].includes(portId(port));
  let mode=transport==='auto'?choice.mode||(native?'auto_probe':null):transport;
  const preferredMode=mode==='tinyusb'?'tinyusb':['tinyusb','usb_reset'].includes(choice.mode)?choice.mode:null;
  if(mode==='tinyusb')mode='auto_probe';
  if(!['no_reset','usb_reset','default_reset','auto_probe'].includes(mode))fail('Choose the ESP32 bootloader connection under Advanced options first. No reset was sent.');
  if(!await confirm('Read the selected ESP32 chip?',mode==='no_reset'?'Inspect the selected waiting ROM port.':'The selected radio will briefly restart into its bootloader, then a normal-boot restart will be requested.','For ESP32 radios only. Reads chip identity and physical flash capacity, not settings, messages or keys. No firmware is downloaded, erased or flashed. This narrows candidates; it does not identify the physical board or verify application startup.','READ ESP32 CHIP'))return;
  const inspection={port,generation,finishing:false};let session=null,info=null;
  const current=()=>state.chipInspection===inspection&&!state.pkg&&!state.plan&&!state.esp&&$('transport-mode').value===transport&&!continuingDeviceFlow()&&(state.port===port&&state.generation===generation||state.port===null&&state.generation===generation+1);
  const assertCurrent=()=>{if(!current()||state.port!==port||state.generation!==generation)fail('The selected radio changed during chip inspection. No further reset or read was authorized.');};
  state.chipInspection=inspection;
  try{
    assertCurrent();
    if(mode==='auto_probe'){
      const result=await tryNativeUsbFallback({preferredMode,
        connect:async(strategy,options)=>{session=new EspSession(port,log);return {session,info:await session.connect(strategy,options)};},
        close:async()=>{if(session){const owned=session;session=null;await owned.close({strict:true});}},
        touch:()=>touch1200(port,'tinyusb'),isCurrent:current,portAvailable:()=>state.port===port&&state.generation===generation,
        log:message=>{log(message);notice(message);},
      });
      if(result.handoff){$('already-bootloader').checked=true;$('transport-mode').value='no_reset';notice('Bootloader handoff requested. Choose the SAME radio’s ROM USB port, then press Read ESP32 chip again. No firmware was loaded or written.');return;}
      session=result.session;info=result.info;mode=result.mode;
    }else{session=new EspSession(port,log);info=await session.connect(mode,{singleReset:true});}
    assertCurrent();rememberEspChipInfo(port,info);
    inspection.finishing=true;
    const physical=chooseConnection({usbInfo:port.getInfo()||{}});
    await session.finishInspection(mode!=='default_reset'&&physical.mode!=='default_reset');
    if(!current())fail('Chip inspection finished, but the selected context changed. Re-select the radio before using its candidate list.');
    if(state.port===port){$('already-bootloader').checked=false;$('device-name').textContent=info.chip+' · board unverified';$('device-meta').textContent=size(info.flashBytes)+' physical flash. Processor read from ROM; choose the exact hardware. Normal startup is not verified.';}
    notice(`${info.chip} and ${size(info.flashBytes)} physical flash read. `+(state.port===port?'Board choices are narrowed; choose the exact hardware. ':'Choose the same radio’s USB port again to use its narrowed board choices. ')+'A normal-boot restart was requested, not verified. No firmware or settings were changed.');
  }finally{
    state.chipInspection=null;
    if(session)await session.close({strict:true});
  }
}
function catalogArchitecture(){
  if(!state.port)return '';
  if(dfuIds.has(portId(state.port))||state.device?.architecture==='nrf52'||$('transport-mode').value==='nrf52')return 'nrf52';
  if(state.device?.architecture==='esp32')return 'esp32';
  return espBoardCandidates({items:[],chipInfo:currentEspChipInfo(),usbInfo:state.port.getInfo()||{}}).architecture;
}
function catalogCandidates(){
  const architecture=catalogArchitecture();
  if(architecture==='nrf52')return nrfBoardCandidates({items:state.items,usbInfo:state.port?.getInfo()||{},hardware:state.detectedHardware||''});
  if(architecture!=='esp32')return {candidates:[],source:'unknown'};
  const result=espBoardCandidates({items:state.items,chipInfo:currentEspChipInfo(),usbInfo:state.port?.getInfo()||{}});
  if(!currentApplicationEvidence()||!isSharedPagerModel(state.device?.model))return result;
  const pager=applicationBoard(),reported=pager.source==='application-radio';
  if(!pager.candidates.length)return result;
  const base=result.architecture?result.candidates:[...new Set(state.items.filter(item=>item.project==='MeshCore'&&item.architecture==='esp32').map(item=>item.hardware))];
  const allowed=base.filter(name=>pager.candidates.includes(name)||(!reported&&name===state.manualSelections.hardware));
  return {...result,candidates:allowed,excluded:[...new Set([...result.excluded,...base.filter(name=>!allowed.includes(name))])],source:reported?'pager-radio':'pager-model'};
}
function showAllChipBoards(){return catalogArchitecture()==='nrf52'?$('show-all-nrf').checked:$('show-all-esp').checked;}
function catalogScopeKey(){const scope=catalogCandidates();return catalogArchitecture()?JSON.stringify([catalogArchitecture(),showAllChipBoards()?'all':scope.source,showAllChipBoards()?[]:scope.candidates]):'';}
function catalogHardwareAllowed(hardware){const {candidates,source}=catalogCandidates();return state.items.some(item=>item.hardware===hardware&&item.architecture===catalogArchitecture())&&(showAllChipBoards()||(!candidates.length&&!source.startsWith('pager-'))||candidates.includes(hardware));}
function filterCatalog(changed = 'project',{preserveArtifact=false,suggestedBuild}={}) {
  const architecture=catalogArchitecture(),priorArtifact=$('artifact').value,candidateScope=catalogCandidates(),candidates=candidateScope.candidates,narrow=architecture&&!showAllChipBoards()&&(candidates.length>0||candidateScope.source.startsWith('pager-'));
  let items = state.items.filter(i => i.project === $('project').value&&(!architecture||i.architecture===architecture)&&(!narrow||candidates.includes(i.hardware)));
  const compatibleHardware=new Set(items.map(item=>item.hardware));
  if(architecture&&state.manualSelections.hardware&&!compatibleHardware.has(state.manualSelections.hardware))for(const key of ['hardware','role','version'])delete state.manualSelections[key];
  for (const id of ['provider','hardware','role','version']) {
    if (['project','provider','hardware','role','version'].indexOf(id) > ['project','provider','hardware','role','version'].indexOf(changed)) {
      // Hardware choices come from the selected provider and device scope.
      options(id,items.map(i => i[id]),id==='hardware'&&narrow?`Matching ${architecture==='nrf52'?'nRF52':catalogCandidates().chipFamily||'ESP32'} boards`:`All ${id === 'hardware' ? architecture==='nrf52'?'nRF52 boards':architecture==='esp32'?'ESP32 boards':'boards' : id + 's'}`);
    }
    if ($(id).value&&!(id==='provider'&&$(id).value==='Custom')) items = items.filter(i => i[id] === $(id).value);
  }
  if($('provider').value==='Custom'){items=[];$('custom-firmware').hidden=false;$('custom-firmware').open=true;}
  items=items.filter(item=>matchesCatalogInstallMode(item,state.installMode));
  const choices=firmwareChoices(items,{showOlder:$('show-older-builds').checked,
    installedTarget:state.device?.firmwareTarget||state.device?.exactTarget||'',
    keepNames:[state.item?.name,linkedCatalogSelections().build,
      preserveArtifact&&priorArtifact!==''?state.items[Number(priorArtifact)]?.name:'']});
  $('older-builds-option').hidden=choices.olderCount===0;
  $('older-builds-hint').hidden=choices.olderCount===0;
  items=choices.items;
  items.sort((a,b)=>Number(isRecommendedBuild(b))-Number(isRecommendedBuild(a))||compareVersions(a.version,b.version));
  let selected=items.includes(suggestedBuild)?suggestedBuild:null;
  if(suggestedBuild===undefined&&['provider','hardware','role'].every(id=>$(id).value)&&
    !state.pkg&&!state.plan&&!state.recovery&&!state.espRecovery&&!state.migration&&!state.migrationApproval&&!state.verification){
    const version=$('version').value;
    const eligible=version?items:items.filter(item=>!isPreviewVersion(item.version));
    const newest=version||latestStableFirmwareVersion(eligible.map(item=>item.version));
    selected=eligible.length===1?eligible[0]:recommendedBuild(eligible.filter(item=>item.version===newest));
  }
  const labelOptions={showHardware:!$('hardware').value,showVersion:!$('version').value};
  const buildOptions=items.map(item=>new Option(firmwareChoiceLabel(item,labelOptions),String(state.items.indexOf(item))));
  if(!selected||(items.length>1&&!isRecommendedBuild(selected)))buildOptions.unshift(new Option(`${items.length} ${items.length===1?'build':'builds'} - choose firmware`,''));
  $('artifact').replaceChildren(...buildOptions);
  if(preserveArtifact&&[...$('artifact').options].some(option=>option.value===priorArtifact))$('artifact').value=priorArtifact;
  else if(selected)$('artifact').value=String(state.items.indexOf(selected));
  try{localStorage.setItem('meshfirmware.selections',JSON.stringify({...Object.fromEntries(['provider','hardware','role','version'].map(id=>[id,$(id).value])),providerExplicit:!!state.manualSelections.provider,versionExplicit:Object.hasOwn(state.manualSelections,'version')}));}catch{}
  updateDownload(); controls();
}
function linkedCatalogSelections() {
  const params=new URLSearchParams(window.location?.search||''),selections={};
  for(const key of ['provider','hardware','role','version','mode','build']){
    const values=params.getAll(key),value=values[0]?.trim();
    if(values.length!==1||!value||value.length>512||/[\x00-\x1f\x7f]/.test(value))continue;
    if(key==='mode'&&!['update','install'].includes(value))continue;
    selections[key]=key==='provider'?catalogProvider(value):key==='hardware'?canonicalHardware(value):value;
  }
  return selections;
}
function currentSelectionLink(){
  const filters=Object.fromEntries(['provider','hardware','role','version'].map(id=>[id,$(id).value||''])),mode=state.installMode,raw=$('artifact').value;
  const filtersOnly=()=>selectionLink({...filters,mode});
  if(state.pkg&&!state.item?.role)return filtersOnly();
  if(raw==='')return filtersOnly();
  if(!/^(?:0|[1-9][0-9]*)$/.test(raw)||!Number.isSafeInteger(Number(raw)))return null;
  const item=state.items[Number(raw)];
  if(!item||item.project!=='MeshCore'||![...$('artifact').options].some(option=>option.value===raw)||!matchesCatalogInstallMode(item,mode)||Object.entries(filters).some(([key,value])=>value&&item[key]!==value))return null;
  if(state.pkg&&(state.item?.name!==item.name||state.item?.url!==item.url))return filtersOnly();
  return selectionLink({provider:item.provider,hardware:item.hardware,role:item.role,version:item.version,mode,build:item.name});
}
function syncSelectionLink(){
  const link=currentSelectionLink();
  if(androidMobile&&!$('open-chrome').hidden)syncChromeLink(link);
  if(link!==state.selectionLink){
    state.selectionLink=link;state.selectionCopyGeneration++;state.selectionCopyPending=null;clearTimeout(state.selectionCopyTimer);state.selectionCopyTimer=null;
    $('copy-selection-link').textContent='Copy selection link';$('selection-link-status').textContent='';$('selection-link-fallback').hidden=true;$('selection-link-text').value=link||'';
  }
  $('copy-selection-link').disabled=state.busy||!link||state.selectionCopyPending!==null;
}
async function copySelectionLink(){
  syncSelectionLink();const link=state.selectionLink;if(!link||state.busy)return;
  clearTimeout(state.selectionCopyTimer);state.selectionCopyTimer=null;
  const generation=++state.selectionCopyGeneration;state.selectionCopyPending=generation;syncSelectionLink();
  const current=()=>state.selectionCopyGeneration===generation&&state.selectionLink===link&&currentSelectionLink()===link;
  const manual=()=>{if(!current())return;$('selection-link-text').value=link;$('selection-link-fallback').hidden=false;$('selection-link-status').textContent='Clipboard unavailable. Copy the link below.';$('selection-link-text').focus?.();$('selection-link-text').select?.();};
  try{
    if(!navigator.clipboard?.writeText){manual();return;}
    await navigator.clipboard.writeText(link);if(!current())return;
    $('selection-link-fallback').hidden=true;$('copy-selection-link').textContent='Link copied';$('selection-link-status').textContent='Link copied. This shares catalog choices only, not device settings or a flash approval.'+(state.pkg&&!state.item?.role?' Local firmware is not included.':'');
    state.selectionCopyTimer=setTimeout(()=>{if(current()){$('copy-selection-link').textContent='Copy selection link';$('selection-link-status').textContent='';}state.selectionCopyTimer=null;},2500);
  }catch{manual();}
  finally{if(state.selectionCopyPending===generation)state.selectionCopyPending=null;syncSelectionLink();}
}
$('copy-selection-link').onclick=copySelectionLink;

// Pass only public catalog choices to Chrome. Never forward arbitrary page
// parameters, URL fragments, device records or a pending update.
function syncChromeLink(selection){
  const url=new URL(selection||'https://mikecarper.github.io/meshfirmware/');
  url.hash='';
  const field=$('chrome-link');
  if(field.value===url.href)return;
  field.value=url.href;
  field.hidden=true;
  $('copy-chrome').textContent='Copy link';
  $('open-chrome').href='intent://'+url.host+url.pathname+url.search+'#Intent;scheme=https;package=com.android.chrome;end';
}
$('copy-chrome').onclick=async()=>{
  const field=$('chrome-link'),link=field.value;
  try{
    await navigator.clipboard.writeText(link);
    if(field.value===link)$('copy-chrome').textContent='Copied. Paste in Chrome';
  }catch{
    field.hidden=false;
    field.focus();
    field.select();
  }
};
const bootloaderReinstallWarning=info=>(info?.localName?info.bootloaderOnly:info?.url?.endsWith('-bl.zip'))
  ?'This ZIP updates only the bootloader. Check that the matching S140 version is installed and back up settings first.'
  :'Over USB, this combined SoftDevice/bootloader DFU ZIP requires reinstalling the exact compatible application afterward. Settings may be lost. The flasher automatically downloads a backup when it can read the running radio.';
const recoveryWarning='Temporary allow-all recovery bridge: choose the CURRENTLY INSTALLED bootloader profile, not the physical target board. It retains that installed identity and relaxes board/version checks. Install the normal bootloader for the actual physical board next, then its compatible application. Plan for application/settings loss; do not leave this bridge installed.';
function selectedBootloader(pkg){const info=state.item?.bootloaderInfo;return info&&pkg.kind!=='application'&&pkg.sha256===info.sha256&&pkg.name===(info.localName||new URL(info.url).pathname.split('/').pop())?info:null;}
function selectedRecovery(pkg){if(!pkg||pkg.architecture!=='nrf52'||pkg.kind==='application')return null;if(state.loadedRecovery?.sha256===pkg.sha256)return state.loadedRecovery;const profile=state.recoveryCatalog?.profiles.find(p=>p.sha256===pkg.sha256);return profile?{...profile,version:state.recoveryCatalog.version}:null;}
function updateRecoveryChoices(){const catalog=state.recoveryCatalog,prior=$('recovery-profile').value;$('recovery-profile').replaceChildren(new Option('Choose the CURRENTLY INSTALLED bootloader profile',''),...(catalog?.profiles||[]).map(p=>new Option(`R_${p.id} · installed identity ${p.installedIdentity}`,p.id)));if(state.recoveryManual&&catalog?.profiles.some(p=>p.id===prior))$('recovery-profile').value=prior;$('recovery-detail').textContent=catalog?`${catalog.cached?'Latest recovery could not be checked; last verified':'Our stable'} OTAFIX ${catalog.version} · ${catalog.profiles.length} temporary recovery profiles. ${recoveryWarning}`:'Recovery catalog unavailable. Normal bootloader/application choices remain usable; a custom recovery ZIP may be chosen manually.';if(catalog){$('download-recovery').href=catalog.bundle.url;$('download-recovery').removeAttribute('aria-disabled');}else{$('download-recovery').removeAttribute('href');$('download-recovery').setAttribute('aria-disabled','true');}}
function setAutomaticSha(value,name=null){$('expected-sha').value=value||'';state.automaticSha=value||null;state.automaticShaName=value?name:null;}
function clearAutomaticSha(name=null){if(name&&name===state.automaticShaName)return;if(state.automaticSha&&$('expected-sha').value.trim().toLowerCase()===state.automaticSha)$('expected-sha').value='';state.automaticSha=null;state.automaticShaName=null;}
function bootloaderItem(){
  let item;
  if($('artifact').value)item=state.items[Number($('artifact').value)]||null;
  else {
    if(!$('hardware').value)return null;
    const items=state.items.filter(i=>i.hardware===$('hardware').value&&(!$('provider').value||i.provider===$('provider').value)),choices=new Map();
    for(const entry of items)if(entry.architecture==='nrf52'&&entry.bootloaderInfo)choices.set(entry.bootloaderInfo.url,entry);
    if(choices.size!==1||items.some(i=>i.architecture!=='nrf52'||!i.bootloaderInfo))return null;
    const entry=[...choices.values()][0];item={hardware:entry.hardware,architecture:entry.architecture,bootloader:entry.bootloader,bootloaderInfo:entry.bootloaderInfo};
  }
  if(item?.hardware!=='Seeed Studio Xiao nRF52 WIO'||item.architecture!=='nrf52')return item;
  // Neither the shared application model nor its catalog's base profile
  // identifies the installed variant. Require fresh evidence from this port.
  if($('hardware').value!==item.hardware||!state.port)return null;
  const running=state.portLabelEvidence?.port===state.port&&state.portLabelEvidence?.device===state.device?state.device?.xiaoBootloaderProfile:null;
  const file=state.bootloaderInfo?.port===state.port&&state.bootloaderInfo?.generation===state.generation?xiaoInfoProfile(state.bootloaderInfo.info,state.port.getInfo()):null;
  if(running&&file&&running!==file)return null;
  return xiaoBootloaderItem({item,snapshot:state.bootloaderCatalog,profile:running||file});
}
function showBootloaderTools(board){
  if(state.finishedFirmware?.kind==='temporary-recovery')return true;
  // Advanced tools follow the verified board match. The shortcut calls this
  // without a board because its automatic backup and restore require Companion.
  if(board?.architecture==='nrf52'&&board.bootloaderInfo)return true;
  const device=state.device||(!state.port?state.bluetooth?.device:null);
  const artifact=$('artifact').value;
  const role=$('role').value||(artifact&&state.items[Number(artifact)]?.role);
  const detectedRole=device?.catalogRole||device?.role;
  return (!role||/^companion/i.test(role))&&(!detectedRole||detectedRole==='bootloader'||/^companion/i.test(detectedRole));
}
async function readCompanionBootloader(link){
  const command='get bootloader.ver';
  try{return cleanCliReply(await new MeshCore(link,{timeoutMs:700}).cli(command),command);}
  catch{return null;} // Version reporting is optional, including over Bluetooth.
}
function bootloaderUpdateContext(){
  const board=bootloaderItem(),device=state.device,info=board?.bootloaderInfo;
  if(!showBootloaderTools()||!state.port||isNonMeshCore(device)||device?.architecture!=='nrf52'||!info||board.architecture!=='nrf52'||dfuIds.has(portId(state.port))||$('already-bootloader').checked)return null;
  const detected=detectBoard({items:state.items,deviceModel:device.model||'',usbInfo:state.port.getInfo()});
  // Only an exact running model can bind this advisory to the selected board.
  // Shared USB IDs and a manually selected different board never offer a ZIP.
  if(!detected.hardware||detected.hardware!==board.hardware)return null;
  return {board,info,assessment:assessBootloaderVersion(device.bootloaderVersion,info.version)};
}
function canPrepareBootloaderUpdate(context,custom=false){return !!context&&(custom||context.assessment.offerUpdate)&&!continuingDeviceFlow()&&!state.esp&&!state.plan&&(!state.pkg||state.pkg.architecture==='nrf52'&&state.pkg.kind==='application'&&!state.pkg.erase);}
function bootloaderShortcut(context){
  if(state.installMode!=='update')return {reason:'Choose Update under Advanced options & troubleshooting → Installation to prepare the bootloader update.'};
  if(!currentApplicationEvidence())return {reason:'Choose the running radio again with Choose USB port. The flasher needs to identify the application before backing it up.'};
  const switchToBinary=state.device.role==='common-cli'&&state.device.companionTerminal===true;
  if(state.device.role!=='companion'&&!switchToBinary)return {reason:'The running radio did not expose the Companion backup interface over USB. The bootloader shortcut needs that interface to save contacts and channels before DFU.'};
  if(!/^[a-f0-9]{64}$/.test(state.device.publicKey||''))return {reason:'Detect the running Companion over USB again so the flasher can verify its identity before backing it up.'};
  const item=$('artifact').value?state.items[Number($('artifact').value)]:null;
  if(item?.architecture==='nrf52'&&/^companion/i.test(item.role)&&item.hardware===context?.board.hardware&&httpsUrl(item.url)===item.url)return {application:item,switchToBinary};
  return {reason:'Select a Companion firmware build for this exact board. The bootloader update needs that application to reinstall afterward.'};
}
function saveBootloaderBackup(backup){
  state.bootloaderBackup=backup;
  try{
    if(backup)sessionStorage.setItem(bootloaderBackupKey,JSON.stringify(backup));
    else sessionStorage.removeItem(bootloaderBackupKey);
    state.bootloaderBackupInMemory=false;
    return true;
  }catch{
    state.bootloaderBackupInMemory=!!backup;
    return false;
  }
}
function bootloaderApplicationToReinstall(pkg){
  const saved=state.bootloaderBackup,item=state.item;
  return saved?.phase==='reinstall'&&pkg?.architecture==='nrf52'&&pkg.kind==='application'&&!pkg.erase&&!pkg.destructive&&
    pkg.name===saved.applicationName&&item?.name===saved.applicationName&&item.url===saved.applicationUrl&&
    canonicalHardware(item.hardware)===saved.hardware&&state.installMode==='update'?saved:null;
}
function canRestoreBootloaderBackup(backup=state.bootloaderBackup){
  const device=state.device;
  return backup?.phase==='restore'&&!restoreWorkflowBlocked()&&!state.verification&&
    currentApplicationEvidence()&&!isNonMeshCore(device)&&device.role==='companion'&&
    canonicalHardware(applicationBoard(device).hardware||'')===backup.hardware&&
    (device.publicKey===backup.targetPublicKey||device.publicKey===backup.archive.payload.publicKey);
}
function updateBootloaderBackupPanel(){
  const backup=state.bootloaderBackup,ready=!!canRestoreBootloaderBackup(backup);
  $('bootloader-backup').hidden=!backup;
  $('restore-bootloader-backup').hidden=backup?.phase!=='restore';
  $('restore-bootloader-backup').disabled=state.busy||!ready;
  $('discard-bootloader-backup').disabled=state.busy;
  if(!backup){$('bootloader-backup-status').textContent='';return;}
  const next={prepared:backup.bootloaderOnly?'Finish the update and check whether the application starts.':'Finish the bootloader update, then reinstall the selected application.',
    reinstall:backup.bootloaderOnly?'Check the running application and settings. Reinstall only if the radio stays in DFU.':`Select the same radio’s DFU port and reinstall ${backup.applicationName}.`,
    verify:'Reconnect the same radio’s application USB port and verify startup.',
    restore:ready?'Restore the saved settings to this radio.':'Connect the same radio’s running Companion over USB to restore its settings.'};
  $('bootloader-backup-status').textContent=
    (state.bootloaderBackupInMemory?'Keep this page open to retain the settings backup. ':'Settings backup saved in this browser tab. ')+next[backup.phase];
}
function quickBootloaderContext(custom=null){
  if($('wireless-update').hidden||$('update-firmware').hidden||state.wirelessDraft||state.bootloaderBackup||state.flashProgress)return null;
  if(state.port){
    if(!useUsbUpdateButton())return null;
    const context=bootloaderUpdateContext();
    return canPrepareBootloaderUpdate(context)&&bootloaderShortcut(context).application?context:null;
  }
  if(!selectedSecureBleItem())return null;
  const context=bluetoothBootloaderContext(custom);
  return context?.assessment.offerUpdate?context:null;
}
function bluetoothBootloaderContext(custom=null){
  const session=state.bluetooth,board=bluetoothUpdateItem();
  if(!board||board!==selectedBleBoard()||board!==bootloaderItem()||!session.device.publicKey)return null;
  if(custom&&board.bootloaderInfo!==custom.source)return null;
  const info=custom?.info||board.bootloaderInfo,assessment=assessBootloaderVersion(session.device.bootloaderVersion,info.version);
  // FE59 through 2.4.15 understands application objects only. Do not reboot
  // those devices into a DFU session that cannot perform this operation.
  const stable=assessment.status==='older'&&/OTAFIX\d+\.\d+\.\d+$/i.test(assessment.reported);
  const secure=stable&&assessBootloaderVersion(assessment.reported,'2.4.15').status==='newer';
  return {session,board,info,assessment,secure};
}
function loadedBluetoothBootloader(){
  if(state.port||state.wirelessDraft||!state.bluetooth?.link.connected||!state.pkg)return null;
  const info=selectedBootloader(state.pkg);
  if(!info)return null;
  const context=bluetoothBootloaderContext();
  const target=`${state.item.hardware} · OTAFIX ${info.version}`;
  if(!context||!sameBootloaderSource(info,context.info)||info.version!==context.info.version)
    return {label:target+'. Select the matching Companion build for the connected radio.'};
  const {assessment,secure}=context;
  const installed=assessment.installedVersion;
  const from=assessment.status==='older'?`OTAFIX ${installed} → ${info.version}`:`OTAFIX ${info.version}`;
  const label=assessment.status==='current'?target+' is already installed. Use USB to reinstall.'
    :assessment.status==='newer'?target+` selected. OTAFIX ${installed} is newer. Bluetooth downgrades are unavailable.`
    :secure?`${context.board.hardware} · ${from} · Bootloader only`
    :`${context.board.hardware} · ${from}. Use USB on a computer. Bluetooth bootloader updates require OTAFIX 2.4.16 or later on the radio.`;
  return {...context,pkg:state.pkg,label};
}
function clearLoadedBootloader(){
  clearAutomaticSha();invalidateFirmwareSelection();updateDownload();updateFirmwareSelectionSummary();
}
function syncQuickBootloader(){
  const context=quickBootloaderContext();
  $('quick-bootloader').hidden=!context;
  $('quick-bootloader-update').disabled=state.busy||!context;
  if(!context)return;
  const {info,assessment,session,secure}=context;
  $('quick-bootloader-version').textContent=`${assessment.installedVersion} → OTAFIX ${info.version}${session&&!secure?' · USB required for this flasher':''}`;
}

// Keep the picker inside the click handler. Bluefy requires a fresh user
// gesture after the Companion disconnects and the DFU service appears.
async function selectBootloaderForUpdate(info,requested){
  let message=requested?'Wait for the radio to restart.':bluetoothDfuInstruction(info);
  for(;;){
    let picker;
    const select=()=>{
      picker=chooseSecureDfuDevice(navigator.bluetooth,info.deviceName).then(device=>({device}),error=>({error}));
    };
    const answer=await choose('Install OTAFIX '+info.version+' on the same radio?',message,
      [['cancel','Cancel'],['continue','Select '+info.deviceName,select]]);
    if(answer!=='continue'||!picker)return null;
    const {device,error}=await picker;
    if(error&&error.name!=='NotFoundError')throw error;
    if(device)clearBluetoothRecovery();
    if(device?.name===info.deviceName)return device;
    message=device?'That bootloader belongs to a different board.':'No bootloader selected. Check that the radio is in Bluetooth DFU mode.';
  }
}
const bluetoothBootloaderRisk='If the radio cannot find 40 KiB of free staging space, it may overwrite the application. Be ready to reinstall it and restore settings.';
const bluetoothBootloaderAdvice='Keep power connected through restart. If the radio stays in DFU, reinstall the matching application before reconnecting.';
function confirmBootloaderWithoutBackup(detail){
  return confirm('Update bootloader without a backup?',detail,
    'No settings backup was saved by the flasher. '+bluetoothBootloaderRisk,
    'CONTINUE WITHOUT BACKUP',{detailLines:true});
}
async function backupForBluetoothBootloader(session,assertCurrent){
  async function withoutBackup(error){
    assertCurrent();
    if(error.code==='BACKUP_IDENTITY_CHANGED')throw error;
    const approved=await confirmBootloaderWithoutBackup(error.message);
    assertCurrent();
    return approved;
  }
  let backup;
  try{backup=await captureBluetoothBackup({downloadFile:false});}
  catch(error){return withoutBackup(error);}
  assertCurrent();
  if(verifyBackup(backup.archive).publicKey!==session.device.publicKey)fail('The backup belongs to a different radio.');
  try{await downloadBluetoothSettingsBackup(backup,assertCurrent);}
  catch(error){return withoutBackup(error);}
  session.backup=backup;
  session.pendingBackup=null;
  return true;
}
async function transferBluetoothBootloader(device,info,packet,draft=null){
  await withFlashProgress('OTAFIX '+info.version,'Connecting to the Bluetooth bootloader...',async recordBytes=>{
    $('flash-progress-title').textContent='Updating bootloader';
    $('flash-progress-warning').textContent='Keep this page open and the radio powered until it restarts.';
    // Only a connected Companion provides the identity for a verification draft.
    if(draft)return sendBluetoothUpdate(device,packet,draft,recordBytes);
    await uploadSecureDfu(device,{...packet,onDiagnostic:log,onProgress:progress,onBytesConfirmed:recordBytes});
  },{completionAdvice:bluetoothBootloaderAdvice,failureAdvice:'Check the installed version before retrying. Use USB if the radio rejects the update.'});
  notice('Bootloader transfer complete. '+bluetoothBootloaderAdvice);
}
async function updateBluetoothBootloader(context,custom=null){
  const {session,board,info,assessment,secure}=context;
  if(!secure){
    await choose('Use USB for this bootloader update',
      'This bootloader cannot update itself through Bluefy. Open this page in Chrome or Edge on a computer, connect the radio by USB and choose Update bootloader. You can still update the application over Bluetooth.',
      [['continue','Got it']]);
    return;
  }
  const assertCurrent=()=>{
    const current=context.pkg?loadedBluetoothBootloader():quickBootloaderContext(custom);
    if(!current?.secure||current.session!==session||current.board!==board||current.info!==info||current.pkg!==context.pkg)
      fail('The radio or firmware selection changed. Reconnect and check the bootloader again.');
  };
  let pkg,packet;
  if(custom){
    ({pkg,packet}=custom);
  }else if(context.pkg){
    pkg=context.pkg;
    packet=prepareSecureBootloader(pkg,info);
  }else{
    progress(0,'Checking the bootloader download…');
    const bytes=await boundedFetch(info.url,{expectedSha256:info.sha256});
    if(bytes.length!==info.size)fail('The bootloader download has the wrong size.');
    pkg=inspectFirmware(new URL(info.url).pathname.split('/').pop(),bytes);
    packet=prepareSecureBootloader(pkg,info);
  }
  assertCurrent();
  if(!await confirm('Update the bootloader over Bluetooth?',
      `${board.hardware}\n${custom?customBootloaderLabel(custom):''}OTAFIX ${assessment.installedVersion} to ${info.version}\nThe flasher will try to save a settings backup first.`,
      bluetoothBootloaderRisk+' Keep power connected until restart. An interruption can require hardware recovery.',
      'BLUETOOTH BOOTLOADER',{detailLines:true,primaryAction:true}))return chooserCancelled;
  assertCurrent();
  if(!await backupForBluetoothBootloader(session,assertCurrent))return chooserCancelled;
  assertCurrent();
  progress(0,'Starting Bluetooth update mode…');
  const requested=await requestBluetoothDfu(session);
  const device=await selectBootloaderForUpdate(info,requested);
  if(!device){progress(0,'Bootloader update cancelled.');return;}
  const sameSelection=context.pkg
    ?state.pkg===context.pkg&&sameBootloaderSource(selectedBootloader(state.pkg),info)&&selectedBleBoard()===board
    :selectedSecureBleItem()===board;
  if(state.port||state.bluetooth!==session||bootloaderItem()!==board||!sameSelection)
    fail('The radio or firmware selection changed. No bootloader was sent.');
  if(context.pkg)clearLoadedBootloader();
  await transferBluetoothBootloader(device,info,packet,{
    method:'bluetooth',component:'bootloader',publicKey:session.device.publicKey,model:session.device.model,
    installed:assessment.installedVersion,sha256:pkg.sha256,item:{name:pkg.name,hardware:board.hardware,version:info.version},
  });
  if(custom)$('custom-bootloader-file').value='';
}
$('quick-bootloader-update').onclick=()=>{
  const context=quickBootloaderContext();
  if(!context||state.busy)return;
  if(!context.session)return $('prepare-bootloader-update').onclick();
  return operation(()=>updateBluetoothBootloader(context),{resumeWorkflow:false});
};
function updateBootloaderOffer(){
  updateBootloaderBackupPanel();
  const context=bootloaderUpdateContext(),panel=$('nrf-bootloader-offer'),button=$('prepare-bootloader-update');
  panel.hidden=!context||!!state.bootloaderBackup;button.hidden=true;button.disabled=true;if(panel.hidden)return;
  const {info,assessment:a}=context,reference=`${info.cached?'last verified stable':'stable'} OTAFIX ${info.version}`;
  let message;
  if(a.status==='current')message=`Reported bootloader ${a.reported} matches our ${reference}. No bootloader update is needed.`;
  else if(a.status==='older')message=`Reported bootloader ${a.reported}; ${reference} is available as a separate board-specific update.`;
  else if(a.status==='non-otafix')message=`Reported non-OTAFIX bootloader ${a.reported}; ${reference} is available as a separate board-specific USB update. A version name alone does not authorize an embedded bootloader update.`;
  else if(a.status==='preview')message=`Reported preview bootloader ${a.reported}; ${reference} is available if you want to replace the preview.`;
  else if(a.status==='newer')message=`Reported bootloader ${a.reported} is newer than our ${reference}. No downgrade is suggested.`;
  else if(a.status==='custom')message=`Reported custom bootloader ${a.reported}; our ${reference} is available in advanced options. It is not treated as an outdated stable release.`;
  else message=`The installed bootloader version could not be verified. Our ${reference} is available in advanced options; an unknown version is not assumed outdated. Application updates can continue.`;
  $('nrf-bootloader-status').textContent=message;
  const canOffer=canPrepareBootloaderUpdate(context);
  const {application,reason,switchToBinary}=bootloaderShortcut(context);
  if(canOffer&&application&&quickBootloaderContext()){panel.hidden=true;return;}
  button.hidden=!canOffer;button.disabled=state.busy||!canOffer||!application;
  $('nrf-bootloader-warning').hidden=!canOffer;
  $('nrf-bootloader-warning').textContent=reason||(switchToBinary?'Switches Companion USB to binary mode and turns off USB logging to back up settings before DFU. ':'Backs up settings before entering DFU. ')+
    'Reinstall the selected application, then restore the saved settings.';
}
function updateArtifactRelease(){
  const loader=state.pkg&&selectedBootloader(state.pkg);
  const item=$('artifact').value?state.items[Number($('artifact').value)]:null;
  const version=loader?'OTAFIX '+loader.version:item?.version;
  $('artifact-release').hidden=!version;
  $('artifact-release-version').textContent=version||'';
}
function rememberLoader(source,installed,device=null){
  state.loaderDetection={source,installed,device,port:state.port,generation:state.generation};
}
function currentLoader(){
  const d=state.loaderDetection;
  if(!d||!$('auto-detect-board').checked||d.port!==state.port||d.generation!==state.generation||
    continuingDeviceFlow()||state.plan||state.pkg||state.bootloaderBackup)return null;
  if(d.catalog!==state.bootloaderCatalog){
    d.catalog=state.bootloaderCatalog;
    d.selection=selectLoader(d.catalog,d.installed,state.recoveryCatalog);
  }
  return d;
}
function standardBootloaderItem(){
  const d=currentLoader(),manual=bootloaderItem();
  if(!d||d.source==='Bluetooth')return manual;
  const choice=d.selection;
  if(!choice||choice.assessment.status==='newer')return null;
  if(!$('hardware').value&&!$('artifact').value)return choice.item;
  // A selected application can veto the recommendation, never disambiguate it.
  return manual?.bootloaderInfo?.url===choice.item.bootloaderInfo.url?manual:null;
}
function updateDetectedLoader(){
  const d=currentLoader(),panel=$('detected-loader'),button=$('detected-loader-action');
  const bluetooth=$('detected-loader-bluetooth');
  bluetooth.hidden=true;
  if(!d&&state.loaderDetection)state.loaderDetection=null;
  if(d||!panel.hidden)updateBootloaderSource();
  panel.hidden=!d;
  button.hidden=true;
  if(!d)return;
  const status=$('detected-loader-status'),help=$('detected-loader-help');
  const ble=d.source==='Bluetooth';
  help.textContent='Confirm the physical board. Several models can share a bootloader.';
  if(!d.selection){
    status.textContent=d.source+' · No matching standard bootloader could be verified.';
    help.textContent='Check your board. For manual selection, turn off Automatic setup under Connection & automatic setup.';
    return;
  }
  const {item,assessment}=d.selection,info=item.bootloaderInfo;
  const title=d.source+' · '+info.label+' · OTAFIX '+d.installed.version;
  const reference=(info.cached?'last verified':'stable')+' '+info.version;
  if(assessment.status==='newer'){
    status.textContent=title+' is newer than '+reference+'. No downgrade suggested.';return;
  }
  if(($('hardware').value||$('artifact').value)&&bootloaderItem()?.bootloaderInfo?.url!==info.url){
    status.textContent=title+'. The selected firmware does not confirm this profile. Check the hardware or clear the selection.';return;
  }
  if(assessment.status==='current'){
    status.textContent=title+(info.cached?' matches the last verified release.':' is up to date.');return;
  }
  status.textContent=title+' · Update available to '+reference+'.';
  if(!ble&&!showBootloaderTools(item))return;
  button.hidden=false;
  bluetooth.hidden=!ble||!d.device?.gatt;
  button.textContent=ble?'Download USB bootloader ZIP':'Load bootloader update';
  help.textContent=ble?'A radio in DFU cannot back up settings. Confirm the physical board and keep the matching application ready.':
    info.url?.endsWith('-bl.zip')?bootloaderReinstallWarning(info):
    'Confirm the physical board and back up settings first. After the USB bootloader update, reinstall the application.';
}
async function detectedBluetoothZip(d){
  if(d?.source!=='Bluetooth'||!d.selection?.assessment.offerUpdate||$('detected-loader-action').hidden)fail('Detect the installed bootloader again.');
  const info=d.selection.item.bootloaderInfo;
  const bytes=await boundedFetch(info.url,{expectedSha256:info.sha256});
  if(currentLoader()!==d||d.selection.item.bootloaderInfo!==info||bytes.length!==info.size)fail('Bootloader selection or ZIP changed. Detect again.');
  return {info,bytes,name:new URL(info.url).pathname.split('/').pop()};
}
$('detected-loader-action').onclick=()=>operation(async()=>{
  const d=currentLoader();
  if(!d?.selection?.assessment.offerUpdate||$('detected-loader-action').hidden)fail('Detect the installed bootloader again.');
  if(d.source!=='Bluetooth')return loadBootloaderFirmware();
  const {name,bytes}=await detectedBluetoothZip(d);
  download(name,bytes,'application/zip');
  notice('Verified bootloader ZIP downloaded for USB DFU. No firmware was written.');
});
$('detected-loader-bluetooth').onclick=()=>operation(async()=>{
  const d=currentLoader();
  if(!d?.device?.gatt||$('detected-loader-bluetooth').hidden)fail('Detect the Bluetooth bootloader again.');
  const {info,bytes,name}=await detectedBluetoothZip(d);
  const packet=prepareSecureBootloader(inspectFirmware(name,bytes),info);
  if(!await confirmBootloaderWithoutBackup(`${info.label}\nOTAFIX ${d.installed.version} to ${info.version} over Bluetooth\nThe radio is already in DFU and cannot provide a settings backup.`))return chooserCancelled;
  if(currentLoader()!==d||d.selection.item.bootloaderInfo!==info||$('detected-loader-bluetooth').hidden)fail('The radio or bootloader changed. Detect again.');
  state.loaderDetection=null;
  await transferBluetoothBootloader(d.device,info,packet);
},{resumeWorkflow:false});
function updateBootloaderSource() {
  const item = $('artifact').value?state.items[Number($('artifact').value)]:null,board=standardBootloaderItem(),info=board?.bootloaderInfo,urls=board?.architecture==='nrf52'?(info?[info.url]:[]):board?.bootloader||[];
  $('bootloader-source').replaceChildren(...urls.map(url=>new Option(`${info?(info.cached?'Last verified ':'')+'OTAFIX '+info.version+' · ':''}${new URL(url).pathname.split('/').pop()}`,url)));
  $('bootloader-detail').textContent=info?`${info.cached?'Latest release could not be checked; using our last verified stable':'Our stable'} OTAFIX ${info.version} · ${info.profile}. SHA-256 is checked before loading. ${info.profile.startsWith('xiao_nrf52840_ble')?'This matches the installed bootloader, not proof of the physical module. Confirm the board and same device. ':''}${bootloaderReinstallWarning(info)}`:item?.hardware==='Seeed Studio Xiao nRF52 WIO'?'XIAO and Sense share an application; read the running repeater or matching DFU INFO_UF2.TXT to identify the installed loader. Confirm the physical board. Application updates remain available.':item?.bootloaderUnavailable||'Select exact hardware or a firmware artifact for its board-specific bootloader recommendation; conflicting profiles require an explicit artifact.';
}
function updateDownload() {
  updateArtifactRelease();
  updateBootloaderSource();
  const item = $('artifact').value?state.items[Number($('artifact').value)]:null;
  if(item){
    $('download-firmware').href=item.url;$('download-firmware').removeAttribute('aria-disabled');
    $('catalog-detail').textContent=[firmwareDowngradeWarning(null,item),item.subtitle,item.notice,item.bootloaderUnavailable].filter(Boolean).join('\n');
  }else{
    $('download-firmware').removeAttribute('href');$('download-firmware').setAttribute('aria-disabled','true');$('catalog-detail').textContent='';
  }
  const links=firmwareFilesLinks({items:state.items,item,provider:$('provider').value||'Keymind Cascade',hardware:$('hardware').value,role:$('role').value});
  const releaseUrl=firmwareReleaseUrl(item);
  $('firmware-release-notes').hidden=!releaseUrl;
  if(releaseUrl)$('firmware-release-notes').href=releaseUrl;
  else $('firmware-release-notes').removeAttribute('href');
  $('firmware-files').href=links.browseUrl;$('firmware-files').title=links.detail;
  const dfu=!!links.downloadUrl&&!!manualDfuItem();
  $('dfu-downloads').hidden=!dfu;
  const fontSource=dfu&&item.provider==='Keymind Cascade'&&item.bootloaderInfo.profile==='heltec_t114'&&
    ['repeater','roomServer','sensor'].includes(item.role)&&
    /^SOURCE - https:\/\/github\.com\/mikecarper\/MeshCore\/tree\/(d63a64a0e78b73d9cebd18dea7265203cf554960)$/m.exec(item.releaseNotes);
  $('dfu-font-license').hidden=!fontSource;
  if(fontSource)$('dfu-font-license').href=`https://github.com/mikecarper/MeshCore/blob/${fontSource[1]}/licenses/MeshNotoCondensed-OFL.txt`;
  else $('dfu-font-license').removeAttribute('href');
  $('manual-download-hint').hidden=dfu;
  $('download-selected-build').hidden=!links.downloadUrl||dfu;
  if(links.downloadUrl){$('download-selected-build').href=links.downloadUrl;$('download-selected-build').removeAttribute('aria-disabled');}
  else{$('download-selected-build').removeAttribute('href');$('download-selected-build').setAttribute('aria-disabled','true');}
  syncSelectionLink();
}
async function boundedFetch(url,{expectedSha256='',onVerified}={}) {
  return fetchFirmwareBytes(httpsUrl(url),{expectedSha256,fetchImpl:fetch,onVerified});
}
async function downloadFirmwareBytes(url,name,expectedSha256=''){
  const source=httpsUrl(url);
  const generation=state.generation;
  try{return await boundedFetch(source,{expectedSha256,onVerified:proof=>{if(state.generation===generation&&proof.sourceUrl===source&&/^[a-f0-9]{64}$/.test(proof.sha256))setAutomaticSha(proof.sha256,name);}});}
  catch(error){
    $('download-firmware').href=source;revealPanel('firmware-choices');revealPanel('image-details');revealPanel('custom-firmware');
    const reason=error.downloadKind?'':' Browser or network restrictions, including CORS, can block access; this page cannot determine which from a failed fetch.';
    throw new Error(`Could not download ${name} from ${new URL(source).hostname}. ${error.message}${reason} Retry the numbered action first. For the manual fallback, use Download firmware, then Choose a local firmware file on this page and select the original file from Downloads. Keep ZIP files zipped; do not extract or drag folders onto the radio. No reset or write was sent.`);
  }
}

$('start-new-radio').onclick=startNewRadio;
async function identifyAndStageUsbBackup(callback,reportStage){
  const device=await operation(callback,{reportStage});
  if(device&&device===state.device)await startEarlyUsbBackup();
}
function isReturningApplicationPort(port,reconnect){
  return !!port&&port.connected!==false&&port!==reconnect.dfuPort&&!dfuIds.has(portId(port));
}
function chooseActivationApplicationPort(reconnect){
  if(reconnect.request||reconnect.applicationPort)return;
  const transfer=state.flashProgress;
  reconnect.message='';
  reconnect.request=(async()=>{
    try{
      const port=await navigator.serial.requestPort();
      if(!isReturningApplicationPort(port,reconnect)){
        reconnect.message='Choose the same radio’s running application USB port. Keep the radio powered.';
        return;
      }
      reconnect.applicationPort=port;
      if(state.flashProgress===transfer&&state.knownApplicationPort?.port===port)state.knownApplicationPort.available=true;
      if(state.flashProgress===transfer||state.flashResult===transfer)closeFlashResult();
    }catch(error){
      reconnect.message=error?.name==='NotFoundError'?'USB selection cancelled. You can choose the application port again.':'USB selection failed. Choose the application port again.';
    }
  })().finally(()=>{
    reconnect.request=null;
    if(state.flashProgress===transfer)syncDfuActivationNotice(transfer);
  });
  syncDfuActivationNotice(transfer);
  return reconnect.request;
}
async function verifySelectedUsbPort(port){
  if(!state.verification||state.port!==port)fail('The application USB port changed before verification. Choose the same radio again.');
  if(state.verification.architecture==='nrf52'&&dfuIds.has(portId(port))){
    await inspectDfuReturn(port,state.verification);
    return;
  }
  state.backupApproved=null;
  if(!state.verification.publicKey&&!pendingMergedCompanionRestore()&&!await confirm('Confirm application interface',state.verification.name,'The previous write may have replaced the node identity. Confirm this is the same physical device.','SAME DEVICE')){
    state.port=null;fail('Application verification port confirmation cancelled.');
  }
  $('already-bootloader').checked=false;notice('Application port selected. Verifying running firmware…');
  await verifyApplication();
}
async function selectUsbPort({flashResult=null}={}){
  const wifiExpansion=state.wifiCompanionExpansion;
  let port;
  try{port = await navigator.serial.requestPort();} // Must remain the first awaited browser operation after the click.
  catch(error){
    if(error?.name==='NotFoundError'&&/^(?:Failed to execute 'requestPort' on 'Serial': )?No port selected by the user\.?$/.test(error.message||'')){
      const help=$('usb-driver-help');
      if(!help.hidden)help.open=true;
      notice(help.hidden?'USB selection cancelled. Your current radio and firmware selection are unchanged.':'No USB port selected. If your radio was missing from the list, open USB connection help above.');
      log('USB selection cancelled by the user. No device operation was sent.');
      return chooserCancelled;
    }
    throw error;
  }
  if(flashResult){
    if(state.flashResult!==flashResult||!state.verification)return;
    if(!isReturningApplicationPort(port,flashResult.reconnect)&&!(ordinaryNrfApplication(state.pkg)&&port.connected!==false&&dfuIds.has(portId(port)))){
      $('flash-progress-warning').textContent=pendingMergedCompanionRestore()?'Choose the same Companion\'s application USB port to restore its settings.':'Choose the same radio\'s running application USB port to verify startup.';
      return;
    }
    closeFlashResult();
  }
  clearBluetoothRecovery();
  clearDfuPreset();
  if(state.radioFailure?.port!==port)state.radioFailure=null;
  if(state.backupApplicationRequest){
    const expectedPublicKey=state.backupApplicationRequest.expectedPublicKey;
    try{await readBackupApplicationPort(port,{expectedPublicKey});}
    catch(error){if(!recoverableBackupConnectionError(error))throw error;showBackupApplicationHelp(error.message);throw backupApplicationRequired();}
    await captureBackup();return;
  }
  const sameModeRadio=state.port===port;
  const previousApproval=state.backupApproved,continuation=continuingDeviceFlow(),queuedPreparation=state.nrfPrepareResume;
  const bluetoothBackup=matchingBluetoothBackup(),selectedUsb=portId(port);
  const retainBluetoothPreparation=!continuation&&!state.esp&&state.installMode==='update'&&bluetoothBackup&&
    (!state.device||state.device.publicKey===bluetoothBackup.device.publicKey)&&
    (dfuIds.has(selectedUsb)||nrfApplicationUsbIds.includes(selectedUsb));
  // A first DFU selection cannot identify physical hardware. Preserve a
  // deliberately preselected manual target, never a prior detected board.
  const manualDfuSelection=dfuIds.has(portId(port))&&!state.device&&!state.detectedHardware&&!state.boardDetected;
  await closeEsp();state.backupApproved=null;
  if(!continuation){
    // A manual connection override belongs to its selected radio, not the next
    // physical device (including after a disconnect). Keep it for handoffs.
    if(state.transportModePort&&state.transportModePort!==port)$('transport-mode').value='auto';
    if(!sameModeRadio){
      if(installModeSource?.port&&installModeSource.port!==port){state.installMode='update';syncInstallMode();installModeSource=null;if(state.manualSelections.provider)applyWadameshInstallDefault({port});}
      else if(installModeSource?.port===null)installModeSource={...installModeSource,port};
    }
    state.finishedFirmware=null;
    state.knownApplicationPort=null;state.autoVerifyAttempt=null;
    $('skip-backup').checked=false;
    if(!sameModeRadio){$('show-all-nrf').checked=false;$('show-all-esp').checked=false;}
    if(state.espChipFilter?.port!==port)state.espChipFilter=null;
    const provider=state.manualSelections.provider;
    clearBackupJson();state.device=null;state.detectedHardware=null;state.backup=null;$('backup-summary').textContent='';
    if(!retainBluetoothPreparation)state.manualSelections=provider?{provider}:{};
    if($('auto-detect-board').checked&&!manualDfuSelection&&!retainBluetoothPreparation)resetAutomaticBoardSelection('Reading the selected USB device. Previous automatic firmware choices were cleared; no image is ready to flash.');
    else updateFirmwareSelectionSummary({reason:'New USB port selected. Review the manual firmware target against this radio.'});
    refreshFirmwareWarnings();progress(0,'New USB port selected. Prepare its firmware before flashing.');
  }
  state.port = port; state.generation++;state.portLabelEvidence=null;clearBootloaderInfoEvidence();state.applicationProbeFailed=false;state.nrfDfuPortRequired=null;
  state.transportModePort=port;
  $('device-name').textContent = `Selected USB ${portId(port)}`; $('device-meta').textContent = 'Port permission granted. Firmware and board identity are not yet verified.'; $('port-status').textContent = dfuIds.has(portId(port)) ? 'DFU port' : 'Port selected';
  if (dfuIds.has(portId(port))&&$('transport-mode').value!=='auto') $('transport-mode').value = 'nrf52';
  $('already-bootloader').checked=dfuIds.has(portId(port));
  state.boardDetected=false;state.recoveryManual=false;state.recoveryDetectionRequested=false;$('board-detection').textContent='Board not detected for this port. Use Detect board & select, or choose hardware manually.';$('recovery-detection').textContent='';$('recovery-profile').value='';$('installed-identity').value='';
  updateReconnectCallout();
  if(state.migrationApproval){state.nrfPrepareResume=null;state.approvalPort=port;await continueApprovedMigration();return;}
  if(state.recovery||state.espRecovery||state.verification)state.nrfPrepareResume=null;
  if(state.recovery){
    const ready=state.recovery.eraseComplete&&state.pkg?.sha256===state.recovery.sha256&&ordinaryNrfApplication(state.pkg)&&dfuIds.has(portId(port));
    if(!await confirm('Re-select the erased radio',state.recovery.name,'Confirm this selected serial DFU interface is the SAME physical radio. Every recovery port change needs a new acknowledgement.','SAME DEVICE')){state.port=null;fail('Recovery port confirmation cancelled.');}
    state.recovery.phase='final';persistFlow('recovery','meshfirmware.nrfRecovery');$('transport-mode').value='nrf52';
    if(ready){
      notice('Preparing the retained application. The erase will not be repeated.');
      await reviewAndFlashSelectedFirmware();
    }else notice(state.recovery.eraseComplete?'Load the original application or choose a matching application-only build.':'Erase completion is uncertain. Check the radio and select a matching application to continue without repeating the erase.');
    return;
  }
  if(state.espRecovery){
    if(!await confirm('Re-select the interrupted ESP32',`${state.espRecovery.mac}\nOriginal image SHA-256 ${state.espRecovery.sha256}`,'Select the SAME physical radio already waiting in ROM. No reset or write is performed by this selection; its MAC and exact plan will be checked again.','SAME DEVICE')){state.port=null;fail('ESP retry port confirmation cancelled.');}
    if(previousApproval?.sourceFirmware==='esp32-merged-restore'&&previousApproval.sha256===state.espRecovery.sha256)state.backupApproved={...previousApproval,port};
    $('transport-mode').value='no_reset';$('already-bootloader').checked=true;notice('Waiting ROM port selected. Load the original exact image and inspect; any chunked retry needs a separate acknowledgement.');return;
  }
  const handoffGeneration=state.generation;
  // Queued reviews reject unrecognized ports below before opening any write dialog.
  const chipBoundMergedResume=state.espRomResume?.pkg===state.pkg&&previousApproval?.sourceFirmware==='esp32-merged-restore'&&!!previousApproval.mergedSourceMac;
  const confirmDfuPortAtWrite=chipBoundMergedResume||queuedPreparation?.reviewAfterReconnect||(dfuIds.has(selectedUsb)&&queuedPreparation?.sourceFirmware==='meshcore-bluetooth');
  if(state.handoff&&!state.recovery&&!state.verification&&!confirmDfuPortAtWrite&&!await confirm('Confirm bootloader handoff',state.device?.model||'Previously selected application','Confirm this is the same physical radio you selected before the restart.','SAME DEVICE')){state.port=null;fail('Bootloader handoff confirmation cancelled.');}
  if(queuedPreparation){
    if(state.port!==port||state.generation!==handoffGeneration||!nrfPreparationMatches(queuedPreparation,previousApproval)){
      state.nrfPrepareResume=null;state.backupApproved=null;fail('The radio, firmware or backup decision changed during USB handoff. Prepare again; no firmware was written.');
    }
    if(!dfuIds.has(portId(port))){
      state.backupApproved=previousApproval;
      notice('That is not a recognized DFU port. Choose the same radio’s returning DFU USB port. For an unlisted bootloader, explicitly check Already in ROM/DFU under Connection & automatic setup to switch to manual preparation. No second reset, backup or firmware write was sent.');return;
    }
  }
  if(state.handoff&&previousApproval)state.backupApproved={...previousApproval,port};
  if(state.verification){await verifySelectedUsbPort(port);return;}
  const espRomResume=state.espRomResume;
  state.espRomResume=null;
  if(state.handoff&&state.pkg?.architecture==='esp32'&&$('transport-mode').value==='no_reset')$('already-bootloader').checked=true;
  updateConnectionChoice();
  if(espRomResume&&state.handoff&&state.pkg===espRomResume.pkg&&state.installMode===espRomResume.installMode&&$('already-bootloader').checked){
    await prepareSelectedFirmware();
    if(espRomResume.reviewAfterReconnect&&state.plan)await flashPreparedFirmware();
    return;
  }
  if(queuedPreparation){
    // Consume once. Reopening the review never approves a write.
    state.nrfPrepareResume=null;
    progress(0,'DFU port selected. Finishing preparation automatically; no second backup is needed…');
    await prepareSelectedFirmware();
    if(queuedPreparation.reviewAfterReconnect&&state.plan)await flashPreparedFirmware();
    return;
  }
  if(retainBluetoothPreparation){
    $('device-meta').textContent='Firmware selection retained. Confirm the physical radio during review.';
    notice('USB port selected. Review & flash can use Bluetooth for the settings backup.');return;
  }
  if($('auto-detect-board').checked&&!state.handoff&&!state.migration){
    const detected=await detectSelectedBoard();
    if(wifiExpansion&&wifiCompanionReady(wifiExpansion.item)&&selectedWifiCompanionItem()===wifiExpansion.item)state.wifiCompanionExpansion=wifiExpansion;
    return detected;
  }
  notice('Port selected. No reset, flash or application probe was sent.');
}
$('select-port').onclick = () => {
  const reconnect=activationReconnect();
  return reconnect?chooseActivationApplicationPort(reconnect):identifyAndStageUsbBackup(selectUsbPort,'USB selection or identification');
};
$('transport-mode').onchange = () => operation(async () => { state.nrfPrepareResume=null;await closeEsp(); state.generation++;state.transportModePort=state.port;updateConnectionChoice(); });
$('already-bootloader').onchange=()=>operation(async()=>{const pending=state.nrfPrepareResume;state.nrfPrepareResume=null;await closeEsp();state.generation++;updateConnectionChoice();if(pending)notice($('already-bootloader').checked?'Manual bootloader selection accepted. Review & flash checks the new port without another reset.':'Automatic DFU preparation cancelled. Review the selected port before preparing again.');});
$('show-all-nrf').onchange=()=>operation(async()=>{
  if(continuingDeviceFlow()||state.plan?.written){$('show-all-nrf').checked=!$('show-all-nrf').checked;fail('Finish the current handoff, recovery or verification before changing the hardware list.');}
  await clearFirmwareSelection();filterCatalog();updateFirmwareSelectionSummary();
});
$('show-all-esp').onchange=()=>operation(async()=>{
  if(continuingDeviceFlow()||state.plan?.written){$('show-all-esp').checked=!$('show-all-esp').checked;fail('Finish the current handoff, recovery or verification before changing the hardware list.');}
  await clearFirmwareSelection();filterCatalog();updateFirmwareSelectionSummary();
});
$('inspect-esp-chip').onclick=()=>operation(inspectSelectedEspChip);
$('auto-detect-board').onchange=()=>operation(async()=>{state.manualSelections={};state.loaderDetection=null;if($('auto-detect-board').checked&&state.port)await detectSelectedBoard();else updateFirmwareSelectionSummary();});
for (const id of ['expert-offset','migration-package','usb-set','erase-source','erase-file']) $(id).onchange = () => operation(async()=>{await closeEsp();state.generation++;});
$('expected-sha').onchange = () => operation(async () => { state.automaticSha=null;state.automaticShaName=null;await closeEsp(); state.generation++; if (state.pkg && $('expected-sha').value.trim() && $('expected-sha').value.trim().toLowerCase() !== state.pkg.sha256) fail('SHA-256 mismatch. Flash plan invalidated.'); });
$('skip-backup').onchange=()=>operation(async()=>{
  if(state.verification||state.plan?.written||state.migrationApproval)fail(canStartNewRadio()?'Use Flash a new device to begin another update, or optionally verify the previous device.':'Finish the current transfer, reset or migration before changing the backup choice.');
  if($('skip-backup').checked)discardEarlyUsbBackup();
  state.nrfPrepareResume=null;state.backupApproved=null;await closeEsp();
});
$('firmware-file').onchange = () => operation(async () => { const file = $('firmware-file').files[0]; if (!file) return; const allowModeSync=customInstallModeSyncAllowed();$('firmware-file').value='';clearAutomaticSha(file.name);await clearFirmwareSelection();if (file.size > 64 << 20) fail('Firmware exceeds 64 MiB.'); await loadFirmware(file.name,new Uint8Array(await file.arrayBuffer()),null,{allowModeSync}); });
$('load-entry').onclick = () => operation(async () => { const entry=$('archive-entry').value,archive=state.archive,context=state.archiveContext,item=context?.hardware?context:null,allowModeSync=customInstallModeSyncAllowed()&&context?.allowModeSync!==false;await clearFirmwareSelection();if(!archive || !entry) fail('Select an archive entry.');const expected=$('expected-sha').value.trim().toLowerCase();if(expected&&(!/^[a-f0-9]{64}$/.test(expected)||hash(archive)!==expected))fail('Release ZIP SHA-256 does not match.');const files=checkedZip(archive,{maxEntries:8192,maxExpanded:512<<20,select:name=>name===entry});$('expected-sha').value='';await loadFirmware(entry.split('/').pop(),files[entry],item,{allowModeSync}); });
$('fetch-custom').onclick = () => operation(async () => { const allowModeSync=customInstallModeSyncAllowed();clearAutomaticSha();await clearFirmwareSelection();const url=httpsUrl($('custom-url').value),name=new URL(url).pathname.split('/').pop();$('download-firmware').href=url;const bytes=await downloadFirmwareBytes(url,name);await loadFirmware(name,bytes,null,{allowModeSync}); });
$('show-older-builds').onchange=()=>operation(async()=>{
  filterCatalog('version',{preserveArtifact:true});updateFirmwareSelectionSummary();
});
$('artifact').onchange = () => operation(async()=>{await clearFirmwareSelection({catalogChange:true});updateDownload();updateFirmwareSelectionSummary();controls();});
// Treat the result as a new local application. USB and Bluetooth both use
// the validated bytes, never a re-download of the catalog's original ZIP.
function resetFontEditor(){
  $('font-zip-error').hidden=true;
  $('font-preview-panel').hidden=true;
  $('font-file').value='';$('font-extra').value='';
  $('font-source').value='stock';$('font-subset').value='all';
  $('font-status').textContent='';
}
function syncFontControls(draft,locked){
  const item=state.items[Number($('artifact').value)];
  const available=state.pkg?state.pkg.architecture==='nrf52'&&state.pkg.kind==='application'&&!state.pkg.destructive:
    $('artifact').value!==''&&item?.architecture==='nrf52'&&item.action==='flash';
  const linked=window.location?.hash==='#display-font';
  $('display-font').hidden=!available&&!linked;
  const info=draft?.fontInfo,pocket=info?.kind==='pocket';
  const blocked=locked||draft?.dirty||draft?.postFlashPlan||draft?.provenance;
  $('font-start').hidden=!linked||!!info||!!blocked;
  $('font-zip').disabled=state.busy||$('font-start').hidden;
  $('font-check').hidden=!available||!!draft;
  $('font-check').disabled=state.busy||locked;
  $('font-editor').hidden=!info;
  $('font-status').textContent=blocked?'Finish the device operation or clear custom radio settings before editing fonts.':
    !available?(state.pkg||$('artifact').value?'The selected firmware does not support display fonts.':''):
    draft?.fontError||(!draft?'Check the application ZIP to see which fonts fit.':
      draft.fontOriginal?'Custom font included. The original ZIP is still available in this session.':
      pocket?'M+ Regular is already included at both sizes. Choose a local typeface to replace it.':
      'This build has '+info.capacity.toLocaleString()+' bytes available for a scalable bitmap font.');
  if(!info)return;
  if(pocket){
    $('font-source').value='local';
    if($('font-subset').value==='ascii')$('font-subset').value='basic';
  }
  $('font-subset').querySelector('[value="ascii"]').disabled=pocket;
  $('font-local').hidden=$('font-source').value!=='local';
  for(const id of ['font-source','font-subset','font-file','font-extra','font-preview','font-use','font-restore','font-save'])
    $(id).disabled=!!(state.busy||blocked||(pocket&&id==='font-source'));
  $('font-save').hidden=$('font-restore').hidden=!draft.fontOriginal;
}
function fontSelection(){
  const draft=state.radioDefaults;
  if(!draft?.fontInfo||radioDefaultsLocked()||draft.dirty||draft.postFlashPlan||draft.provenance||
     state.pkg?.sha256!==draft.sourceSha256||hash(draft.bytes)!==draft.sourceSha256)
    fail('Check the current display build before customizing.');
  return draft;
}
const fontOperation=callback=>operation(callback,{scrollNextStep:false,resumeWorkflow:false});
$('font-zip').onchange=()=>fontOperation(async()=>{
  const input=$('font-zip'),file=input.files[0];
  input.value='';
  if(!file||radioDefaultsLocked()||$('font-start').hidden)return;
  const message=$('font-zip-error');
  message.hidden=true;
  try{
    if(!/\.zip$/i.test(file.name)||file.size>(64<<20))fail('Choose an application ZIP up to 64 MiB.');
    const bytes=new Uint8Array(await file.arrayBuffer());
    // Validate before switching providers so an incompatible ZIP leaves the current selection intact.
    displayFontInfo(inspectFirmware(file.name,bytes));
    if(radioDefaultsLocked()||$('font-start').hidden)return;
    $('provider').value='Custom';
    await changeCatalogSelection('provider');
    clearAutomaticSha(file.name);
    await loadFirmware(file.name,bytes);
  }catch(error){
    message.textContent=error.message;
    message.hidden=false;
  }
});
$('font-check').onclick=()=>fontOperation(fetchSelectedFirmware);
for(const id of ['font-source','font-subset','font-file','font-extra'])$(id).oninput=()=>{
  if(state.radioDefaults)state.radioDefaults.fontPreview=null;
  $('font-preview-panel').hidden=true;
  syncFontControls(state.radioDefaults,radioDefaultsLocked());
};
$('font-sample').oninput=()=>{
  const preview=state.radioDefaults?.fontPreview;
  if(preview)previewFont($('font-canvas'),preview.faces,$('font-sample').value);
};
$('font-preview').onclick=()=>fontOperation(async()=>{
  const draft=fontSelection(),info=draft.fontInfo;
  draft.fontPreview=null;
  $('font-preview-panel').hidden=true;
  const options={subset:$('font-subset').value,extra:$('font-extra').value};
  const file=$('font-file').files[0],local=$('font-source').value==='local';
  const stock=info.kind==='bitmap'?await loadBundledFont():null;
  const build=raster=>makeDisplayFont(info,stock,raster,options);
  const preview=local?await rasterizeFont(file,build):build(null);
  if(fontSelection()!==draft)fail('The selected build changed during conversion.');
  draft.fontPreview=preview;
  $('font-sample').oninput();
  $('font-usage').textContent=preview.faces.map(f=>f.used.toLocaleString()+' / '+f.capacity.toLocaleString()+' bytes').join(' · ')+
    ' · '+preview.count+' characters'+(preview.fallback?' · '+preview.fallback+' from the original font':'')+
    (preview.fit?' · '+preview.fit:'');
  $('font-preview-panel').hidden=false;
});
$('font-use').onclick=()=>fontOperation(async()=>{
  const draft=fontSelection();
  if(!draft.fontPreview)fail('Preview this font before applying it.');
  const result=applyDisplayFont(draft.name,draft.bytes,draft.sourceSha256,draft.fontPreview);
  const original=draft.fontOriginal||{name:draft.name,bytes:draft.bytes,sha256:draft.sourceSha256,
    expected:draft.verifiedSourceSha256,item:state.localFirmware?null:state.item};
  setAutomaticSha('');
  await loadFirmware('custom-font-'+original.name,result.bytes,null,{allowModeSync:false});
  if(state.pkg?.sha256!==result.pkg.sha256)fail('The customized ZIP could not be selected.');
  state.radioDefaults.fontOriginal=original;
  setAutomaticSha(state.pkg.sha256,state.pkg.name);
  log('Display font applied locally. Original SHA-256 '+original.sha256+'. New SHA-256 '+state.pkg.sha256+'.');
  notice('Font applied. Save this ZIP or continue flashing. No device data has been written.');
});
$('font-restore').onclick=()=>fontOperation(async()=>{
  const original=fontSelection().fontOriginal;
  if(!original||hash(original.bytes)!==original.sha256)fail('Select the original firmware again.');
  setAutomaticSha(original.expected||'',original.name);
  await loadFirmware(original.name,original.bytes,original.item,{allowModeSync:false});
  notice('Original firmware restored. No device data has been written.');
});
$('font-save').onclick=()=>fontOperation(async()=>{
  const draft=fontSelection();
  if(!draft.fontOriginal)fail('Apply the font before saving the ZIP.');
  download(draft.name,draft.bytes);
});

$('radio-defaults-load').onclick=()=>operation(inspectSelectedRadioDefaults);
$('radio-defaults-apply').onclick=()=>operation(applyRadioDefaults);
$('radio-defaults-usb').onchange=editRadioDefaults;
$('radio-preset').onchange=chooseRadioPreset;
$('radio-defaults-download').onclick=()=>operation(async()=>{const draft=state.radioDefaults;if(!draft?.provenance||!draft.customizedBytes||draft.dirty||hash(draft.customizedBytes)!==state.pkg?.sha256)fail('Apply valid defaults before saving the customized firmware.');download('custom-defaults-'+draft.name,draft.customizedBytes);notice('Customized firmware download started. This does not flash the radio.');});
for(const id of ['radio-defaults-enabled',...radioDefaultsFields,'media-mesh-preset','media-mesh-cross',...mediaMeshFields]){const edited=()=>{if(id==='media-mesh-preset')selectMediaMesh('media-mesh-preset','media-mesh-cross');if(radioDefaultsFields.includes(id))$('radio-preset').value='custom';editRadioDefaults();};$(id).onchange=edited;$(id).oninput=edited;}
$('bootloader-source').onchange=controls;
async function loadBootloaderFirmware(){
  const url=$('bootloader-source').value,source=standardBootloaderItem(),item=source?{...source,bootloader:[...(source.bootloader||[])],...(source.bootloaderInfo?{bootloaderInfo:{...source.bootloaderInfo}}:{})}:null,info=item?.bootloaderInfo;
  if(!showBootloaderTools(item))fail('Choose exact hardware with a verified bootloader for this firmware role.');
  const port=state.port,device=state.device;
  const selection=['provider','hardware','role','artifact'].map(id=>$(id).value);
  await clearFirmwareSelection();
  const generation=state.generation;
  if(!url||!item)fail('Choose exact hardware or an explicit board firmware artifact and its bootloader ZIP.');
  if(item.architecture==='nrf52'&&(!info||info.url!==url||!item.bootloader?.includes(url)))fail('No verified stable bootloader from our fork is available for this exact hardware. Select a custom ZIP manually if you intend a recovery.');
  $('download-firmware').href=httpsUrl(url);
  try{
    setAutomaticSha(info?.sha256||'',new URL(url).pathname.split('/').pop());
    const bytes=await boundedFetch(url,{expectedSha256:info?.sha256||''});
    if(state.port!==port||state.device!==device||state.generation!==generation||['provider','hardware','role','artifact'].some((id,index)=>$(id).value!==selection[index]))fail('The selected radio or bootloader changed. Review it again.');
    if(info&&bytes.length!==info.size)fail('Published bootloader size does not match the downloaded ZIP.');
    await loadFirmware(new URL(url).pathname.split('/').pop(),bytes,item);
    if(loadedBluetoothBootloader()){
      $('progress').hidden=$('progress-label').hidden=true;
      notice('');
    }else if(info)notice(`Our stable OTAFIX ${info.version} loaded and SHA-256 verified. ${bootloaderReinstallWarning(info)}`);
  }catch(error){revealPanel('image-details');revealPanel('custom-firmware');throw new Error(error.message+' If this exact build is not hosted and the source blocks fetching, download the bootloader ZIP and choose it locally.');}
}
$('load-bootloader').onclick=()=>operation(loadBootloaderFirmware);

// XIAO profile resolution produces a fresh descriptor on every call.
function sameBootloaderSource(a,b){
  return !!a&&!!b&&['profile','deviceName','url','sha256'].every(key=>a[key]===b[key]);
}
function customBootloaderRoute(){
  const board=bootloaderItem(),source=board?.bootloaderInfo;
  if(!source||board.architecture!=='nrf52'||!secureBleTarget(source))return {hint:'Select an exact nRF52 board with an OTAFIX profile.'};
  if(state.wirelessDraft||state.bootloaderBackup||continuingDeviceFlow()||restoreWorkflowBlocked()||state.plan||state.flashProgress||state.backupApplicationRequest)
    return {hint:'Finish the current update or restore first.'};
  if(state.installMode!=='update')return {hint:'Choose Update under Installation first.'};
  if(state.pkg&&(state.pkg.kind!=='application'||state.pkg.erase))return {hint:'A component is already loaded. Review it or reselect your firmware.'};
  if(!state.port&&state.bluetooth?.link.connected){
    const session=state.bluetooth;
    if(bluetoothUpdateItem()!==board||selectedSecureBleItem()!==board||!session.device.publicKey)
      return {hint:'Select the connected Companion’s matching application.'};
    const current=assessBootloaderVersion(session.device.bootloaderVersion,'2.4.15');
    if(current.status!=='newer'||!/OTAFIX\d+\.\d+\.\d+$/i.test(current.reported))
      return {hint:'Use USB for this update. Bluetooth bootloader updates require OTAFIX 2.4.16 or later on the radio.'};
    return {board,source,session,transport:'bluetooth',hint:board.hardware+' · Bluetooth · newer versions only'};
  }
  if(!state.port)return {hint:'Connect the radio over USB or Bluetooth first.'};
  const context=bootloaderUpdateContext();
  if(!dfuIds.has(portId(state.port))&&(state.device?.role==='companion'||state.device?.companionTerminal)){
    if(!canPrepareBootloaderUpdate(context,true))return {hint:'Identify the running Companion and select its exact board first.'};
    const shortcut=bootloaderShortcut(context);
    if(!shortcut.application)return {hint:shortcut.reason};
    return {board,source,transport:'usb',backup:true,hint:board.hardware+' · USB · settings backup included'};
  }
  if(!dfuIds.has(portId(state.port))&&state.detectedHardware&&state.detectedHardware!==board.hardware)
    return {hint:'Select the connected radio’s hardware first.'};
  return {board,source,transport:'usb',hint:board.hardware+' · USB · review before flashing'};
}
function updateCustomBootloaderControls(){
  const route=customBootloaderRoute(),button=$('custom-bootloader-update');
  $('custom-bootloader-status').textContent=route.hint;
  button.disabled=state.busy||!route.transport||!$('custom-bootloader-file').files?.length;
  button.textContent=route.session?'Update bootloader over Bluetooth':route.backup?'Update bootloader over USB':'Load custom bootloader';
}
function customBootloaderLabel({pkg}){
  return 'Custom ZIP · '+pkg.name+'\nSHA-256 '+pkg.sha256+'\n';
}
async function loadLocalBootloader(board,{pkg,bytes,info}){
  clearAutomaticSha();
  await loadFirmware(pkg.name,bytes,{hardware:board.hardware,architecture:'nrf52',name:pkg.name,bootloaderInfo:info},{allowModeSync:false});
  if(state.pkg?.sha256!==pkg.sha256||selectedBootloader(state.pkg)!==info)fail('The selected bootloader changed. Check the ZIP again.');
  $('custom-bootloader-file').value='';
  notice('Custom OTAFIX '+info.version+' loaded. '+bootloaderReinstallWarning(info));
}
$('custom-bootloader-file').onchange=()=>{
  updateCustomBootloaderControls();
  updateNextAction({scroll:!$('custom-bootloader-update').disabled});
};
for(const id of ['custom-bootloader-options','advanced-options']){
  $(id).addEventListener('toggle',()=>{
    if(state.nextActionElement===$('custom-bootloader-update')&&!$(id).open)updateNextAction({scroll:false});
  });
}
$('custom-bootloader-update').onclick=()=>operation(async()=>{
  const route=customBootloaderRoute(),file=$('custom-bootloader-file').files?.[0];
  if(!route.transport)fail(route.hint);
  if(!file||!/[.]zip$/i.test(file.name)||file.size>4<<20)fail('Choose one standard OTAFIX bootloader ZIP up to 4 MiB.');
  const {board,source,transport,session}=route,port=state.port,generation=state.generation;
  const bytes=new Uint8Array(await file.arrayBuffer()),pkg=inspectFirmware(file.name,bytes);
  const {version,packet}=prepareCustomBootloader(pkg,source,transport);
  const info={...source,version,sha256:pkg.sha256,size:bytes.length,localName:pkg.name,bootloaderOnly:pkg.kind==='bootloader'};
  const custom={source,info,bytes,pkg,packet};
  const assertCurrent=()=>{
    const current=customBootloaderRoute();
    if(current.transport!==transport||current.session!==session||state.port!==port||state.generation!==generation||
       !sameBootloaderSource(current.source,source)||current.board.hardware!==board.hardware||current.backup!==route.backup||$('custom-bootloader-file').files[0]!==file)
      fail('The selected board or file changed. Review the custom bootloader again.');
  };
  assertCurrent();
  if(session){
    const context=quickBootloaderContext(custom);
    if(!context?.secure)fail('Choose a newer bootloader for this Companion. Use USB to reinstall the same version.');
    return updateBluetoothBootloader(context,custom);
  }
  if(!await confirm('Use custom OTAFIX '+version+' over USB?',board.hardware+'\n'+customBootloaderLabel(custom),
    'Only use a ZIP from a source you trust. '+bootloaderReinstallWarning(info),'USE CUSTOM BOOTLOADER',{detailLines:true,primaryAction:true}))return chooserCancelled;
  assertCurrent();
  if(route.backup)return prepareUsbBootloaderUpdate(custom);
  await loadLocalBootloader(board,custom);
});
async function updateDfuKeyStatus() {
  const record = await savedDfuKey();
  $('dfu-key-status').textContent = record
    ? `Saved ${record.privateKey ? 'signing' : 'public'} key ${publicKeyFingerprint(record.publicKey)}`
    : 'Generate, import, or derive a signing key.';
  return record;
}
async function requireDfuKey() {
  const record = await updateDfuKeyStatus();
  if (!record) fail('Generate, import, or derive a signing key first.');
  return record;
}
$('dfu-key-generate').onclick = () => operation(async () => {
  if (await savedDfuKey() && !confirm('Replace the signing key saved in this browser? Existing radios still trust their installed key. Keep its backup.')) return;
  const {record, backup} = await generateDfuKey();
  await saveDfuKey(record);
  download(`otafix-dfu-${publicKeyFingerprint(record.publicKey)}.pem`, backup, 'application/x-pem-file');
  await updateDfuKeyStatus();
});
$('dfu-key-derive').onclick = () => operation(async () => {
  const input = $('dfu-key-phrase'), phrase = input.value;
  input.value = '';
  const {record, backup} = await deriveDfuKey(phrase);
  const previous = await savedDfuKey();
  if (previous && hash(previous.publicKey) !== hash(record.publicKey)
      && !confirm('Replace the signing key saved in this browser? Existing radios still trust their installed key.')) return;
  await saveDfuKey(record);
  download(`otafix-dfu-${publicKeyFingerprint(record.publicKey)}.pem`, backup, 'application/x-pem-file');
  await updateDfuKeyStatus();
  notice('Use the same password to recreate this signing key.');
});
$('dfu-key-import').onchange = () => operation(async () => {
  const input = $('dfu-key-import'), file = input.files[0];
  input.value = '';
  if (!file) return;
  if (file.size > 4096) fail('Choose a P-256 key PEM.');
  const record = await importDfuKey(await file.text());
  const previous = await savedDfuKey();
  if (previous?.privateKey && !record.privateKey && hash(previous.publicKey) === hash(record.publicKey)) return;
  if (previous && hash(previous.publicKey) !== hash(record.publicKey)
      && !confirm('Replace the signing key saved in this browser? Existing radios still trust their installed key.')) return;
  await saveDfuKey(record);
  await updateDfuKeyStatus();
});
async function prepareDfuKeyImage() {
  const item = bootloaderItem(), info = item?.bootloaderInfo, template = info?.keyTemplate;
  if (!template || item.architecture !== 'nrf52' || continuingDeviceFlow())
    fail('Choose an exact board that offers a verified signed-only bootloader.');
  const generation = state.generation;
  const record = await requireDfuKey();
  const [code, standard] = await Promise.all([
    boundedFetch(template.url, {expectedSha256: template.sha256}),
    boundedFetch(info.url, {expectedSha256: info.sha256})
  ]);
  if (code.length !== template.size || standard.length !== info.size
      || state.generation !== generation || bootloaderItem()?.bootloaderInfo?.url !== info.url)
    fail('Bootloader download size or selected board changed.');
  return {item, info, record, personalized: personalizeBootloader(code, standard, record.publicKey, info.deviceName)};
}
$('dfu-key-install').onclick = () => operation(async () => {
  const {item, info, personalized, record} = await prepareDfuKeyImage();
  const name = `${info.profile}-signed-only-${publicKeyFingerprint(record.publicKey)}.zip`;
  await clearFirmwareSelection();
  const zip = installationZip(personalized);
  setAutomaticSha(hash(zip), name);
  await loadFirmware(name, zip, item);
  notice('Signed-only bootloader prepared. Review the board and application reinstall before flashing.');
});
$('dfu-key-sign').onclick = () => operation(async () => {
  const pkg = state.pkg, item = state.item, record = await requireDfuKey();
  if (!record.privateKey) fail('Import the matching private key to sign an application.');
  const signed = await signApplicationZip(pkg, record.privateKey);
  if (state.pkg !== pkg) fail('The selected application changed.');
  const name = pkg.name.replace(/\.zip$/i, '-signed.zip');
  await clearFirmwareSelection();
  setAutomaticSha(hash(signed), name);
  await loadFirmware(name, signed, item);
  download(name, signed, 'application/zip');
  notice(`Application signed with ${publicKeyFingerprint(record.publicKey)} and ready for review.`);
});
$('dfu-key-recover').onclick = () => operation(async () => {
  const {info, personalized, record} = await prepareDfuKeyImage();
  const seed = crypto.getRandomValues(new Uint8Array(32));
  try {
    const recovery = recoveryMota(personalized, seed);
    const name = `${info.profile}-key-recovery-${recovery.mid}.mota`;
    download(name, recovery.bytes);
    const result = $('dfu-key-recovery');
    result.textContent = [
      `Replacement BLE key: ${publicKeyFingerprint(record.publicKey)}`,
      `Seed ${name} on your LoRa OTA source.`,
      'On the target, use authenticated MeshCore admin:',
      `ota key add ${recovery.signer}`,
      `ota pull ${recovery.mid} flash`,
      'Wait for Ready, then run ota bootloader.',
      'Install using the MID and hash reported by the target.',
      'After verifying recovery, remove the one-time trusted signer:',
      `ota key rm ${recovery.signer}`
    ].join('\n');
    result.hidden = false;
  } finally {
    seed.fill(0);
  }
});
updateDfuKeyStatus().catch(() => {
  $('dfu-key-status').textContent = 'Browser key storage is unavailable.';
});

$('prepare-bootloader-update').onclick=()=>operation(()=>prepareUsbBootloaderUpdate());
async function prepareUsbBootloaderUpdate(custom=null){
  const context=bootloaderUpdateContext();
  if(!canPrepareBootloaderUpdate(context,!!custom)||state.bootloaderBackup)
    fail('The board-specific bootloader update is unavailable for the current selection or operation.');
  const {application,reason,switchToBinary}=bootloaderShortcut(context);
  if(!application)fail(reason);
  const port=state.port,identity=state.device.publicKey;
  progress(0,'Preparing the bootloader image…');
  if(custom){
    if(!sameBootloaderSource(context.info,custom.source))fail('The selected board changed. Check the custom ZIP again.');
    await loadLocalBootloader(context.board,custom);
  }else{
    updateDownload();$('bootloader-source').value=context.info.url;
    await loadBootloaderFirmware();
  }
  const pkg=state.pkg,generation=state.generation;
  const assertCurrent=()=>{
    if(!pkg||state.port!==port||state.generation!==generation||state.pkg!==pkg||
      state.items[Number($('artifact').value)]!==application||selectedBootloader(pkg)?.sha256!==(custom?.pkg.sha256||context.info.sha256))
      fail('The radio or firmware changed during bootloader preparation.');
  };
  assertCurrent();
  if(switchToBinary)progress(0,'Switching Companion USB to binary mode for the settings backup…');
  let backup;
  try{
    backup=await captureBackup({downloadFile:false,bootloaderTarget:{publicKey:identity,hardware:context.board.hardware,switchToBinary}});
    const payload=verifyBackup(backup.archive);
    assertCurrent();
    if(backup.port!==port||payload.role!=='companion'||payload.publicKey!==identity)
      fail('A verified settings backup from this radio is required before the bootloader update.');
  }catch(error){
    if(state.pkg===pkg&&!state.plan&&!continuingDeviceFlow())await clearFirmwareSelection();
    const message=`Bootloader update stopped before DFU. ${error.message}`;
    progress(0,message);
    throw new Error(message,{cause:error});
  }
  saveBootloaderBackup({phase:'prepared',bootloaderSha:pkg.sha256,bootloaderOnly:pkg.kind==='bootloader',hardware:canonicalHardware(application.hardware),
    applicationName:application.name,applicationUrl:application.url,archive:backup.archive});
  downloadSettingsBackup(backup);
  state.backupApproved={sha256:pkg.sha256,port,publicKey:identity,sourceFirmware:'bootloader-shortcut'};
  await reviewAndFlashSelectedFirmware();
}
$('recovery-profile').onchange=()=>{state.recoveryManual=true;$('recovery-detection').textContent=$('recovery-profile').value?`Manual choice R_${$('recovery-profile').value}; confirm it matches the currently installed bootloader, not the physical target board.`:'';controls();};
$('match-recovery').onclick=()=>operation(async()=>{if(state.migration||state.recovery||state.espRecovery)fail('Finish the pending write or migration before selecting a different recovery profile.');matchInstalledRecovery($('installed-identity').value.trim());});
$('load-recovery').onclick=()=>operation(async()=>{
  const catalog=state.recoveryCatalog,id=$('recovery-profile').value,file=$('recovery-bundle').files[0];await clearFirmwareSelection();
  if(!catalog||!id||!catalog.profiles.some(p=>p.id===id))fail('Choose the exact CURRENTLY INSTALLED bootloader profile. Ambiguous hints require manual selection; the physical target board does not choose its recovery bridge.');
  let bundle;try{if(file){if(file.size!==catalog.bundle.size)fail('Recovery bundle size does not match the verified release.');bundle=new Uint8Array(await file.arrayBuffer());}else bundle=await boundedFetch(catalog.bundle.url,{expectedSha256:catalog.bundle.sha256||''});}catch(error){throw new Error(`${error.message} Use Download recovery bundle, select that exact local bundle here, then load the selected profile again.`);}
  const loaded=recoveryPackage(catalog,id,bundle);setAutomaticSha(loaded.profile.sha256,loaded.name);await loadFirmware(loaded.name,loaded.bytes);state.loadedRecovery={...loaded.profile,version:catalog.version};$('image-warning').textContent=[...state.pkg.warnings,recoveryWarning].join(' ');
  notice(`Verified OTAFIX ${catalog.version} R_${id} ZIP loaded for installed identity ${loaded.profile.installedIdentity}. No device commands were sent. ${recoveryWarning}`);
});
for (const id of ['project','provider','hardware','role','version']) $(id).onchange = () => operation(()=>changeCatalogSelection(id));
async function changeCatalogSelection(id){
  await clearFirmwareSelection({catalogChange:true});state.manualSelections[id]=$(id).value;
  if(id==='hardware'&&currentApplicationEvidence()&&!rememberPagerVariant({storage:localStorage,device:state.device,hardware:$(id).value,items:state.items}))forgetPagerVariant({storage:localStorage,device:state.device});
  if(id==='project'||id==='provider'){for(const next of ['hardware','role','version'])delete state.manualSelections[next];}
  else if(id==='hardware')delete state.manualSelections.role;
  if(id==='provider'){
    $('custom-firmware').hidden=$('provider').value!=='Custom';
    if(!isWadamesh($('provider').value)&&installModeSource?.kind==='provider'){state.installMode='update';installModeSource=null;syncInstallMode();}
    applyWadameshInstallDefault();
  }else applyDefaultProvider();
  if(['hardware','role'].includes(id)&&!Object.hasOwn(state.manualSelections,'version'))$('version').value='';
  filterCatalog(id);
  if(['hardware','role'].includes(id)&&!Object.hasOwn(state.manualSelections,'version')&&$('provider').value==='Keymind Cascade'&&$('hardware').value&&$('role').value){
    const newest=latestStableFirmwareVersion([...$('version').options].map(option=>option.value));
    if(newest){$('version').value=newest;filterCatalog('version');}
  }
  // The previous application's role can be stale during a DFU handoff.
  const manualDfuBuild=state.handoff&&id==='role'&&isRecommendedBuild(state.items[$('artifact').value]);
  if($('auto-detect-board').checked&&!manualDfuBuild)applyAutomaticSelections();else updateFirmwareSelectionSummary();
}
for(const [id,mode]of [['install-mode-update','update'],['install-mode-install','install']])$(id).onchange=()=>$(id).checked?operation(()=>setInstallMode(mode)):undefined;
async function fetchSelectedFirmware(){
  const item = $('artifact').value?state.items[Number($('artifact').value)]:null; if (!item) fail('Choose an artifact.');
  await clearFirmwareSelection();
  notice('Downloading firmware into browser memory…');
  setAutomaticSha(item.sha256||'',item.name);
  const bytes=await downloadFirmwareBytes(item.url,item.name,item.sha256||'');
  // Validation errors are not network/CORS errors. Keep their exact cause.
  await loadFirmware(item.name,bytes,item);
}
$('fetch-firmware').onclick=()=>operation(fetchSelectedFirmware);
function nrfPreparationMatches(pending,approval){
  return !!pending&&state.nrfPrepareResume===pending&&state.handoff&&pending.pkg===state.pkg&&pending.sha256===state.pkg?.sha256&&pending.installMode===state.installMode&&pending.approval===approval&&approval?.sha256===pending.sha256&&approval?.port===pending.port&&(approval.publicKey||null)===pending.publicKey&&(approval.skipped===true)===pending.skipped&&(approval.sourceFirmware||null)===pending.sourceFirmware&&state.backupApproved===null&&!state.migrationApproval&&!state.migration&&!state.recovery&&!state.espRecovery&&!state.verification&&!state.backupApplicationRequest&&!state.esp&&!state.plan?.written;
}
async function requestNrf52Handoff({resumePreparation=false,reviewAfterReconnect=false}={}){
  const port=state.port,generation=state.generation,pkg=state.pkg,approval=state.backupApproved,installMode=state.installMode;
  const nativeApplication=nrfApplicationUsbIds.includes(portId(port));
  let disconnectedDuringOpen=false;
  state.nrfPrepareResume=null;
  state.handoff=true;
  try{await touch1200(port,'nrf52');}
  catch(error){
    // Windows can report a network error before the 1200-baud open resolves.
    // Keep the workflow only if Web Serial saw this selected native port leave.
    // The returning DFU port still requires explicit same-device selection.
    disconnectedDuringOpen=!error.nrf52HandoffPending&&error.name==='NetworkError'&&nativeApplication
      &&state.port===null&&state.generation===generation+1&&state.handoff;
    if(!error.nrf52HandoffPending&&!disconnectedDuringOpen){state.handoff=false;throw error;}
    log((disconnectedDuringOpen?'The selected application port disconnected during the USB bootloader request.':'The radio disconnected during the final USB reset request.')+' DFU entry is not yet verified; no second reset was sent.');
  }
  if(resumePreparation&&pkg?.architecture==='nrf52'&&state.pkg===pkg&&state.installMode===installMode&&state.backupApproved===approval&&approval?.sha256===pkg.sha256&&approval?.port===port){
    state.nrfPrepareResume=Object.freeze({pkg,sha256:pkg.sha256,installMode,approval,port,publicKey:approval.publicKey||null,skipped:approval.skipped===true,sourceFirmware:approval.sourceFirmware||null,reviewAfterReconnect});
  }
  state.port=null;state.plan=null;state.generation++;$('port-status').textContent='Select DFU port';
  progress(0,'USB handoff requested. Select the same radio\'s DFU port. No firmware has been written.');
  const handoffNotice=disconnectedDuringOpen?'The application port disconnected during the bootloader request.':'The radio is restarting into its USB bootloader.';
  const next=state.nrfPrepareResume?.reviewAfterReconnect?'The final review will open automatically. ':state.nrfPrepareResume?'Then choose Review & flash. No second backup is needed. ':'Then continue with the highlighted action. ';
  notice(handoffNotice+' Keep the cable connected. Select the same radio\'s DFU serial port. '+next+(disconnectedDuringOpen?'':'No button presses on the radio are needed. ')+'No firmware has been written yet.');
}
$('touch').onclick = () => operation(async () => {
  if(state.migration) fail('A migration is pending. Do not reset the bridge. Complete or recover its verified migration first.');
  if(state.espRecovery)fail('An interrupted ESP32 write is pending. Select its waiting ROM port without another reset.');
  const mode = connectionMode();
  if (!['tinyusb','nrf52'].includes(mode)) fail('Use this only for TinyUSB applications or nRF52 runtime. Other modes enter ROM during inspection.');
  if (dfuIds.has(portId(state.port))) fail('Already a known DFU port; no 1200-baud touch is needed.');
  await ensureBackup();
  if (mode!=='nrf52'&&!await confirm('Enter USB bootloader?','This resets the selected application USB interface. A new port may appear.','Bluetooth may disconnect. Select the same physical device again after the touch.','ENTER BOOTLOADER')) return;
  const manualBootAdvice=mode==='tinyusb'?xiaoS3ManualBootAdvice({usbInfo:state.port?.getInfo?.(),model:state.device?.model}):'';
  await closeEsp();if(mode==='nrf52'){await requestNrf52Handoff();return;}
  state.handoff=true; try { await touch1200(state.port,mode); } catch (error) { log(`The touch was interrupted (${error.message}). Delivery is uncertain; no second touch was sent.`); }
  state.handoff=true;state.port = null; state.generation++; $('port-status').textContent = 'Select bootloader port'; $('device-name').textContent = 'USB handoff requested'; notice('Choose USB port again for the same device. Set ESP32 to already in ROM, or select the nRF52 DFU port. If a VM captures the reconnect, pause its USB auto-capture before retrying.'+(manualBootAdvice?' '+manualBootAdvice:''));
  if (mode === 'tinyusb') $('transport-mode').value = 'no_reset';
});
$('probe').onclick = () => identifyAndStageUsbBackup(detectSelectedBoard,'Application identification');
$('read-bootloader-info').onclick=()=>operation(readSelectedBootloaderInfo,{reportStage:'Read bootloader information'});
$('verify-app').onclick=()=>operation(verifyApplication,{reportStage:'Startup verification'});
$('retry').onclick=()=>{if(state.esp)$('transport-mode').value='no_reset';return $('prepare').onclick();};
$('binary-mode').onclick=()=>operation(async()=>{
  requireMeshCoreApplication();
  if(!await confirm('Enter Full Companion binary mode?','Only use this for MeshCore Full Companion text mode.','This may persistently turn USB logging off so binary commands can work. It does not flash or reboot the radio.','BINARY MODE')) return;
  invalidateApplicationEvidence();await linkOperation(link=>enterCompanionBinary(link,{allowLoggingChange:true}));
  notice('Binary mode confirmed. USB logging is off; it will not be re-enabled automatically. Read the running node or create a backup.');
});
function currentNrfApplication(){
  return !!state.device&&state.portLabelEvidence?.port===state.port&&state.portLabelEvidence?.device===state.device&&!isBootloaderInfo()&&state.device.architecture==='nrf52';
}
// Selecting an nRF52 ZIP establishes the protocol, never the current USB mode.
// Probe only an unidentified selected port, without sending a reset or DFU command;
// opening a USB adapter may nevertheless restart the attached device.
// an ambiguous result needs an explicit confirmation that DFU is already ready.
async function resolveNrfPortMode(pkg){
  if(dfuIds.has(portId(state.port))||currentAcknowledgedNrfDfu())return;
  if(state.recovery||$('already-bootloader').checked||currentManualNrfDfu()){requireNrfDfuPort();return;}
  if(canUseBluetoothHandoff())return;
  const port=state.port,generation=state.generation,installMode=state.installMode,hardware=selectedHardware();
  const assertCurrent=()=>{if(state.port!==port||state.generation!==generation||state.pkg!==pkg||state.installMode!==installMode||selectedHardware()!==hardware)fail('The selected radio or firmware changed. Prepare again; no reset command or firmware write was sent.');};
  if(!currentNrfLastAttempt()&&currentNrfApplication())return;
  if(!currentNrfLastAttempt()&&!state.handoff&&!state.device&&!state.applicationProbeFailed&&$('auto-detect-board').checked){
    notice('Checking the selected USB port for a running application. No reset command or firmware write is sent; some USB adapters may restart when opened.');
    try{await linkOperation(readApplication);assertCurrent();}
    catch(error){
      assertCurrent();
      if(error?.code!=='APPLICATION_UNIDENTIFIED')throw error;
      state.applicationProbeFailed=true;
      log('The running application was not identified. No reset command or DFU command was sent.');
    }
  }
  if(!currentNrfLastAttempt()&&currentNrfApplication())return;
  if(canRestartNrfApplication()&&state.applicationProbeFailed&&!state.skipBackupForOperation)return;
  if(state.skipBackupForOperation&&canRestartNrfApplication()){
    const answer=await choose(`Restart the ${hardware} into USB DFU?`,
      `Confirm that the selected USB port belongs to your ${hardware}. Keep it plugged in while it restarts, then select its new DFU port. Its name and product ID can change. You’ll review the firmware before it’s written.`,
      [['stop','Cancel'],['continue','Restart into USB DFU']]);
    assertCurrent();
    if(answer!=='continue'||!canRestartNrfApplication())fail('Preparation stopped before USB restart.');
    return;
  }
  requireNrfDfuPort();
  const fresh=state.portLabelEvidence?.port===state.port&&state.portLabelEvidence?.device===state.device&&!isBootloaderInfo();
  if(!currentNrfLastAttempt()&&fresh&&state.device)fail('The running application did not identify this port as nRF52. Select the intended radio or its DFU port; no reset or firmware write was sent.');
  const accepted=await confirm('Is this the radio’s DFU port?',`${hardware||'Selected nRF52 radio'} · ${portId(port)}`,'The port mode is unverified. Continue only if this is the same physical radio and it is already waiting in Adafruit-compatible serial DFU. This confirmation does not reset or flash it; the image and board still require review.','USE NRF DFU PORT');
  assertCurrent();if(!accepted)fail('DFU port confirmation cancelled. No reset or firmware write was sent.');
  state.nrfManualDfu=Object.freeze({port,generation,pkg,sha256:pkg.sha256,installMode,hardware});updateConnectionChoice();
}
// The factory eraser is itself a bootable application. Confirm the final
// application can be accepted before authorizing that first destructive step.
function checkUsbApplication(pkg,info,hardware){
  if(!info?.serial||!info.idle||info.low||info.signed)fail('Cannot confirm USB DFU readiness. Check power, connection and the bootloader signing mode.');
  checkNrfApplicationCapacity(pkg,info);
  if(!info.profile||info.profile.recovery)fail('Cannot confirm the installed DFU profile. Reconnect the radio and try again.');
  checkNrfApplicationTarget(pkg,info.profile);
  const match=resolveDfuProfile(info.profile,state.bootloaderCatalog?.manifest,state.recoveryCatalog,state.items);
  if(!match?.compatible||!hardware||
    (match.hardware?canonicalHardware(match.hardware)!==canonicalHardware(hardware):match.id!==state.item?.bootloaderInfo?.profile)){
    fail('The USB bootloader does not match the selected hardware. Check the radio and application build.');
  }
  return match;
}
async function prepareRecoveryApplication(pkg,recovery){
  const {port,generation,item,installMode}=state;
  const replacing=recovery.sha256!==pkg.sha256;
  // A RAK in DFU often has no running model. Its payload and selected board
  // must still agree, and the normal physical-board confirmation still runs.
  const board=boardAssessment(pkg);
  const missingDevice=board.deviceFamily==='unknown'&&['rak3401','rak4631'].includes(board.payloadFamily)&&
    board.payloadFamily===board.selectionFamily;
  if(!ordinaryNrfApplication(pkg)||!dfuIds.has(portId(port))||!recovery.hardware||
    !item||!state.items.includes(item)||item.project!=='MeshCore'||item.action!=='flash'||
    item.name!==pkg.name||item.local||state.localFirmware||!item.bootloaderInfo?.profile||
    (item.sha256&&item.sha256!==pkg.sha256)||
    canonicalHardware(item.hardware)!==canonicalHardware(recovery.hardware)||
    firmwareBoardAssessment(pkg).status==='mismatch'||(board.requiresOverride&&!missingDevice)){
    fail('Select the original final firmware or a matching MeshCore application-only build for the same radio. No erase will be repeated.');
  }
  const assertCurrent=()=>{
    if(state.port!==port||port.connected===false||generation!==state.generation||state.pkg!==pkg||
      state.item!==item||state.recovery!==recovery||state.installMode!==installMode||recovery.phase!=='final'){
      fail('Recovery selection changed. No firmware was sent.');
    }
  };
  const link=new SerialLink(port);
  let info;
  await link.open();
  try{
    assertCurrent();
    info=(await readNrfDfuInfo(link,{image:false,assertCurrent}))?.info;
  }finally{await link.close();}
  assertCurrent();
  const match=checkUsbApplication(pkg,info,recovery.hardware);
  if(!replacing&&recovery.returnProfile&&!sameDfuProfile(recovery.returnProfile,info))fail('The returning DFU profile changed. No application was sent.');
  if(match.id!==item.bootloaderInfo.profile)fail('Cannot confirm a matching DFU profile. No application was sent.');
  // A shared profile can confirm the loader, never the specific carrier.
  // Keep this manual even when the same USB interface comes back.
  const warning=(recovery.eraseComplete?'':'The previous erase was not confirmed. Stored data may remain. ')+
    (match.hardware?'':`Several boards share this bootloader. Check that the physical board is ${recovery.hardware}. `)+
    'Confirm this is the same physical radio. Only the selected application will be sent. The erase will not be repeated.';
  if(!await confirm(replacing?'Replace the pending application?':'Continue without another erase?',
    recovery.hardware+'\n'+(replacing?recovery.name+' → ':'')+pkg.name+'\nSHA-256 '+pkg.sha256,warning,'APPLICATION ONLY'))return;
  assertCurrent();
  // Keep the original pending digest until the final transfer succeeds.
  // Cancellation or another disconnect must not authorize a replacement.
  state.plan={installMode,generation,port,sha256:pkg.sha256,erasePkg:null,returnProfile:info};
  notice('Application ready for review. No further erase.');
}
async function prepareSelectedFirmware({waitForRom=false,reviewAfterReconnect=false}={}) {
  assertRadioDefaultsReady();
  assertFirmwareNotCompleted();
  if (missingCatalogErase()) fail('This build has no published serial erase ZIP. Choose a recovery option under Installation.');
  if(!state.pkg&&$('artifact').value)await fetchSelectedFirmware();
  const pkg = state.pkg; if (!pkg) fail('Select an exact firmware build first.'); await closeEsp();
  if(state.recovery&&state.recovery.phase!=='final')fail('Erase requires an explicit selection of the same radio’s newly enumerated DFU port.');
  if(state.recovery&&pkg.architecture!=='nrf52')fail('nRF52 recovery is pending. Select its original final firmware.');
  if(state.migration && (pkg.architecture!=='esp32' || state.migration.sha256!==pkg.sha256)) fail('Select the original ESP32 firmware for the pending migration. No reset is permitted for another image.');
  if(state.espRecovery&&(pkg.architecture!=='esp32'||state.espRecovery.sha256!==pkg.sha256))fail('Select the original exact ESP32 firmware for this pending write retry.');
  assertInstallModePackage(pkg);
  if ($('expected-sha').value.trim() && $('expected-sha').value.trim().toLowerCase() !== pkg.sha256) fail('SHA-256 mismatch.');
  if (pkg.architecture === 'uf2') {
    if($('transport-mode').value==='nrf52') fail('nRF52 uses serial DFU ZIPs, not a mounted drive. Select the matching DFU ZIP.');
    if (!window.showDirectoryPicker) fail('This advanced UF2-only path needs a browser with a folder picker. Use desktop Chrome or Edge so the page can copy the single UF2 file to the radio’s bootloader drive. Do not copy downloaded folders.');
    notice('Advanced UF2-only step: choose the radio’s bootloader drive in the folder picker, not your Downloads folder. This page will copy one UF2 file after confirmation; do not drag downloaded folders onto the radio.');
    const directory=await window.showDirectoryPicker({mode:'readwrite'}), infoFile=await directory.getFileHandle('INFO_UF2.TXT'), info=await (await infoFile.getFile()).text();
    if(/nrf52|nrf528|nordic/i.test(info)) fail('This is an nRF52 bootloader. Use its serial DFU port and a matching DFU ZIP; drive copying is disabled for nRF52.');
    if (!/UF2 Bootloader|Board-ID:/i.test(info)) fail('This directory has no recognized UF2 bootloader identity.');
    state.directory=directory; state.plan={installMode:state.installMode,generation:state.generation,sha256:pkg.sha256,port:state.port,uf2Info:info.slice(0,2048)}; $('device-name').textContent=directory.name; $('device-meta').textContent=info.slice(0,250); notice('UF2 drive identity read. Confirm board compatibility before copying.'); return;
  }
  if (pkg.architecture === 'nrf52') {
    if (missingCatalogErase()) fail('This build has no published serial erase ZIP. Choose a recovery option under Installation.');
    if (connectionMode() !== 'nrf52') fail('Select nRF52 DFU mode and its bootloader port.');
    await resolveNrfPortMode(pkg);
    await ensureBackup();
    if(state.pkg!==pkg||!state.port)fail('The radio or firmware changed before DFU preparation. Prepare the intended radio again.');
    if(state.installMode==='update'&&state.backup?.port===state.port)checkBackedUpAppSpace(pkg,state.backup,state.device);
    if(!state.recovery&&!dfuIds.has(portId(state.port))&&!$('already-bootloader').checked&&!currentManualNrfDfu()&&!currentAcknowledgedNrfDfu()){
      const ordinaryUpdate=state.installMode==='update'&&pkg.kind==='application'&&pkg.mode===4&&!pkg.destructive&&!pkg.erase&&!pkg.expert&&!isMeshtasticMigration();
      const bootloaderShortcut=state.backupApproved?.sourceFirmware==='bootloader-shortcut';
      if(reviewAfterReconnect&&ordinaryUpdate&&await tryUsbSlotUpdate(pkg))return;
      await requestNrf52Handoff({resumePreparation:true,reviewAfterReconnect:reviewAfterReconnect&&(ordinaryUpdate||bootloaderShortcut)});return;
    }
    if(state.recovery&&(!state.recovery.eraseComplete||state.recovery.sha256!==pkg.sha256))return prepareRecoveryApplication(pkg,state.recovery);
    const wipe=!state.recovery&&!pkg.erase&&pkg.kind==='application'&&$('flash-action').value==='wipe',erasePkg=wipe?await erasePackage():null;
    state.plan = { installMode:state.installMode,generation:state.generation,port:state.port,sha256:pkg.sha256,erasePkg,returnProfile:state.recovery?.returnProfile };
    progress(0,erasePkg?'DFU ready. Review & flash will erase first, then install the selected firmware after reconnecting.':'DFU ready. Review & flash the selected firmware.');
    notice(erasePkg?'Both final firmware and destructive erase ZIP validated. Review & flash runs erase first, retains the final image, and requires reselecting the same DFU radio before final write.':'DFU ZIP validated. Board identity and any directional override will be checked immediately before this write.'); return;
  }
  let mode = connectionMode({allowFallback:true});
  const assertConnectionMode=()=>{
    if(state.migration && !state.migration.uart && mode!=='no_reset') fail('Pending USB migration: use already in ROM / no reset. A reset could interrupt the bridge.');
    if(state.migrationApproval&&mode!=='no_reset'&&state.port!==state.approvalResetPort)fail('A newly selected interface cannot use the original port’s automatic reset permission. Select an already waiting ROM port without resetting, or stop automatic continuation and inspect manually.');
    if(state.espRecovery&&mode!=='no_reset')fail('ESP32 write recovery must use the waiting ROM port without resetting it.');
    if (!['no_reset','usb_reset','default_reset','auto_probe','tinyusb'].includes(mode)) fail('Enter the ESP32 bootloader first, then explicitly select its ROM port.');
    if(state.migration?.uart&&!state.migration.settled){
      const beforeStart=['writing','written'].includes(state.migration.phase);
      if(!beforeStart||mode!=='no_reset')fail('The UART migration must report settled state before any ROM reset. Use Wait for migration; a pre-start write retry can only inspect an already waiting ROM without resetting it.');
    }
  };
  assertConnectionMode();
  const expertText = $('expert-offset').value.trim();
  const expertOffset = pkg.expert && /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(expertText) ? Number(expertText) : undefined;
  if(pkg.expert && !Number.isSafeInteger(expertOffset)) fail('Enter the explicit flash offset for this component. No offset is guessed.');
  await ensureBackup();
  if(!state.port||state.pkg!==pkg)fail('The selected radio or image changed before bootloader inspection.');
  // Backup rereads the node. Fresh live evidence may supersede a historical
  // hint or introduce a conflict; never reset using the pre-backup choice.
  mode=connectionMode({allowFallback:true});assertConnectionMode();
  const manualBootAdvice=xiaoS3ManualBootAdvice({usbInfo:state.port.getInfo(),model:state.device?.model});
  const testingConnection=mode==='auto_probe',preferredMode=testingConnection&&['tinyusb','usb_reset'].includes(state.connection?.mode)?state.connection.mode:null;
  const mergedBackup=state.backupApproved?.sourceFirmware==='esp32-merged-restore'?state.backupApproved:null;
  if(mode==='tinyusb'){
    if(!mergedBackup?.mergedSourceMac&&!await confirm('Enter the detected USB bootloader?',state.device?.model||'Selected TinyUSB application','Backup was considered first. This resets only the selected radio, without flashing it. Then choose the ROM port for that same radio.','ENTER BOOTLOADER'))return;
    state.handoff=true;try{await touch1200(state.port,'tinyusb');}catch(error){log(`Bootloader entry was interrupted (${error.message}); no second touch was sent.`);}
    if(mergedBackup)state.espRomResume={pkg,installMode:state.installMode,reviewAfterReconnect};
    state.port=null;state.generation++;$('transport-mode').value='no_reset';$('already-bootloader').checked=true;$('port-status').textContent='Choose same ROM radio';notice('Bootloader entry requested, not yet verified. Choose the same radio’s ROM port; its connection strategy is already set. Then Prepare update verifies chip and partitions. If the device disappears, pause VMs with USB auto-capture before retrying; do not assume a 30-second return.'+(manualBootAdvice?' '+manualBootAdvice:''));return;
  }
  const trialPort=state.port,trialGeneration=state.generation,trialInstallMode=state.installMode;
  state.handoff=true;
  let esp;
  try {
    const portAvailable=()=>state.port===trialPort&&state.generation===trialGeneration;
    const sameSelection=()=>state.pkg===pkg&&state.installMode===trialInstallMode;
    const connect=async(strategy,options)=>{
      esp=new EspSession(trialPort,log);state.esp=esp;
      return {info:await esp.connect(strategy,options),session:esp,mode:strategy};
    };
    const close=async()=>{
      const active=state.esp;
      if(active)await active.close({strict:true});
      if(state.esp===active){state.esp=null;state.plan=null;}
    };
    let result,signalError=false;
    try{
      if(testingConnection){
        state.connectionTrial={port:trialPort,generation:trialGeneration};
        result=await tryNativeUsbFallback({preferredMode,connect,close,portAvailable,
          touch:()=>touch1200(trialPort,'tinyusb'),log,
          isCurrent:()=>sameSelection()&&$('transport-mode').value==='auto'&&!state.migration&&!state.migrationApproval&&!state.recovery&&!state.espRecovery&&!state.verification&&(portAvailable()||state.port===null&&state.generation===trialGeneration+1),
        });
      }else result=await connect(mode,{singleReset:!!state.migrationApproval&&mode!=='no_reset'});
    }catch(error){
      if(waitForRom&&mode==='no_reset'&&readinessError(error))error.romNotReady=true;
      if(mode==='no_reset'||state.migration||state.migrationApproval||!serialControlSignalError(error))throw error;
      signalError=true;log(`${error.message} Checking for the bootloader without another reset.`);
      result=await recoverEspRomAfterSignalError({error,close,connect,portAvailable:()=>sameSelection()&&portAvailable()});
    }
    if(!sameSelection()||(!portAvailable()&&!(state.port===null&&state.generation===trialGeneration+1)))fail('The radio or image changed during USB connection testing. No write was performed.');
    if(!result||result.handoff){
      const connected=portAvailable();
      await closeEsp();state.port=null;state.generation++;$('transport-mode').value='no_reset';$('already-bootloader').checked=true;$('port-status').textContent='Choose same ROM radio';
      const kit=/^Heltec v4 R8$/i.test(selectedHardware());
      if(signalError){
        state.device=null;state.boardDetected=false;
      }
      if(signalError||mergedBackup)state.espRomResume={pkg,installMode:trialInstallMode,reviewAfterReconnect};
      progress(0,'Bootloader handoff requested, not yet verified.');
      const buttons=kit?'USER, tap RST, then release USER':'BOOT, tap RESET, then release BOOT';
      notice(signalError?`${connected?'Hold':'If no bootloader port appears, hold'} ${buttons}. Select the same radio’s USB port.`:'Select the same radio’s bootloader USB port. Nothing has been erased or written.'+(manualBootAdvice?' '+manualBootAdvice:''));
      return;
    }
    if(!portAvailable())fail('The radio disconnected during USB inspection. Select the same radio again.');
    const {info}=result;esp=result.session;mode=result.mode;
    if(testingConnection||signalError)$('connection-summary').textContent=`USB verified by ROM response (${mode}).`;
    if(state.migration && (state.migration.sha256!==pkg.sha256 || state.migration.mac!==info.mac)) fail('A migration is pending. Select its original firmware and the same physical chip.');
    if(state.espRecovery&&info.mac!==state.espRecovery.mac)fail('Different physical ESP32 chip: the interrupted write belongs to another MAC.');
    if(state.backupApproved?.sourceMac&&info.mac!==state.backupApproved.sourceMac)fail('Different physical chip: the Ripple backup belongs to '+state.backupApproved.sourceMac+'. No firmware write was performed.');
    if(mergedBackup?.mergedSourceMac&&info.mac!==mergedBackup.mergedSourceMac)fail('The ESP32 ROM belongs to a different chip than the saved Companion backup. Choose the intended radio. No firmware write was performed.');
    const planner = pkg.merged || pkg.expert || wadameshSelected() ? null : (state.planner ||= new BrowserPlanner());
    const packageFile=$('migration-package').files[0],setFile=$('usb-set').files[0];
    if((packageFile?.size||0)>(32<<20) || (setFile?.size||0)>(32<<20)) fail('Migration artifact exceeds 32 MiB.');
    const args={planner,packageBytes:packageFile?new Uint8Array(await packageFile.arrayBuffer()):null,usbSetBytes:setFile?new Uint8Array(await setFile.arrayBuffer()):null,resume:!!state.migration,expertOffset,recovery:state.espRecovery,resolveFirmwareName:customFirmwarePlannerName,...(wadameshSelected()?{migrationDisabledReason:'Wadamesh TAK needs its own merged image and partition layout for first installation. Choose Erase & new install. A Keymind expansion bridge cannot be used for this provider.'}:{})};
    let prepared;
    for(let attempt=0;attempt<5;attempt++) {
      try { prepared=await esp.prepare(pkg,args);break; }
      catch(error) {
        if(!error.download){if(state.radioDefaults?.provenance&&!pkg.merged)throw new Error(`${error.message} Customized defaults cannot use a partition-expansion package tied to the unmodified release. If expansion is required, restore the original firmware defaults and expand first, or use an explicitly approved merged erase/new install. No write was performed.`);throw error;}
        const {url}=error.download;
        let bytes;
        try { bytes=await boundedFetch(url); }
        catch(downloadError) { $('download-migration').href=httpsUrl(url);$('download-migration').hidden=false;revealPanel('migration-options');fail(`Could not automatically download the exact migration artifact: ${downloadError.message||String(downloadError)} Use the Download exact migration artifact link, select the exact migration ZIP / pinned USB set under Partition migration artifacts, and inspect again. No write was performed.`); }
        await planner.call('download',{url,bytes});
      }
    }
    if(!prepared) fail('Could not resolve all exact migration artifacts.');
    if(prepared.needed&&state.radioDefaults?.provenance)fail('Partition expansion requires the original published application. Restore original firmware defaults and expand first, or choose a merged erase/new install. No write was performed.');
    if(state.port!==trialPort||state.generation!==trialGeneration||state.pkg!==pkg||state.installMode!==trialInstallMode||state.esp!==esp)fail('The selected radio, image or session changed during preparation. Discarding the stale plan; no write was performed.');
    if(prepared.recoveryResolved){state.espRecovery=null;persistEspRecovery();}
    state.plan = { ...prepared,installMode:trialInstallMode,generation:trialGeneration,port:trialPort,transportMode:mode };
    rememberEspChipInfo(trialPort,info);
    if(prepared.compatibilityWarnings?.length)log(prepared.compatibilityWarnings.join('\n'));
    $('device-name').textContent = `${info.chip} · ${info.mac}`; $('device-meta').textContent = `${size(info.flashBytes)} physical flash · ROM security checks passed`;
    if(prepared.chunkedRecovery)notice('Exact ESP32 write recovery plan verified for this MAC and image. Review & flash offers separately acknowledged 16 KiB writes with independent readback; no whole-chip erase is repeated.');
    else if(prepared.needed) { $('migration-status').textContent=`Verified USB migration for ${prepared.board}; exact firmware ${prepared.firmware_version}. Keep this tab open until final verification.`; notice(prepared.resume===false&&state.migration?'Original source layout verified. The partial bridge can be rewritten safely before it is started; review and acknowledge the migration again.':'Partition expansion is needed. Review & flash writes the verified USB bridge first. No application or bridge has been written yet.'); }
    else notice(`Read-only plan ready for ${info.mac}. Offsets: ${state.plan.addresses.map(n => '0x' + n.toString(16)).join(', ')}.`);
  }
  catch (error) {
    try{await closeEsp();}catch(closeError){log(`Serial close: ${closeError.message}`);}
    let reported=error;
    if(manualBootAdvice&&(error.connectionFallbackExhausted===true||error.romHandshakeFailed===true||error.romNotReady===true)){
      // A browser may return a read-only DOMException. Keep its recovery flags
      // without trying to mutate its message property.
      reported=Object.assign(new Error('',{cause:error}),error);
      reported.message=`${error.message||String(error)} ${manualBootAdvice}`;
      reported.name=error.name||'Error';
    }
    if(testingConnection){progress(0,`Automatic connection testing stopped: ${reported.message||String(reported)}`);if(state.port===trialPort&&state.generation===trialGeneration){state.connectionTrial={port:trialPort,generation:trialGeneration,failed:true};state.handoff=false;updateConnectionChoice();}}
    throw reported;
  }
}
$('prepare').onclick = () => operation(prepareSelectedFirmware,{reportStage:'Backup and preparation'});
function nrfApplicationActivationCheck(pkg,reconnect=null){
  const port=state.port,generation=state.generation,plan=state.plan,device=state.device,item=state.item,known=state.knownApplicationPort,installMode=state.installMode,sha256=pkg?.sha256,publicKey=known?.publicKey;
  if(pkg?.architecture!=='nrf52'||pkg.kind!=='application'||pkg.destructive||pkg.erase||pkg.expert||installMode!=='update'||!port||!plan||plan.port!==port||plan.generation!==generation||plan.sha256!==sha256||plan.erasePkg||state.recovery||state.migration||state.migrationApproval||state.espRecovery||state.verification||state.backupApplicationRequest||state.esp||state.nrfPrepareResume||!known?.port||!/^[a-f0-9]{64}$/i.test(publicKey||'')||device?.publicKey!==publicKey)return null;
  const isCurrent=()=>{
    const expectedDisconnect=state.port===null&&state.generation===generation+1;
    return state.pkg===pkg&&pkg.sha256===sha256&&state.installMode===installMode&&state.item===item&&state.knownApplicationPort===known&&known.publicKey===publicKey&&device.publicKey===publicKey
      &&(state.port===port&&state.generation===generation||expectedDisconnect)&&(state.device===device||expectedDisconnect&&state.device===null)&&(state.plan===plan||expectedDisconnect&&state.plan===null)
      &&!state.recovery&&!state.migration&&!state.migrationApproval&&!state.espRecovery&&!state.verification&&!state.backupApplicationRequest&&!state.esp&&!state.nrfPrepareResume
      &&(!state.flashProgress||state.flashProgress.sha256===sha256&&state.flashProgress.name===pkg.name);
  };
  const roleText=item?.role||pkg.name;
  const expectedRole=/companion/i.test(roleText)?'companion':/repeater|room|sensor/i.test(roleText)?'common-cli':null;
  const expectedCatalogRole=expectedRole==='common-cli'?
    (/repeater/i.test(roleText)?'repeater':/room/i.test(roleText)?'roomServer':'sensor'):null;
  const hardware=canonicalHardware(item?.hardware||applicationBoard(device).hardware||selectedHardware());
  const check=createNrfActivationCheck({pkg,device,knownApplicationPort:known,hardware,expectedRole,expectedCatalogRole,isCurrent,log:message=>log('Activation check: '+message),
    modelMatches:fresh=>verificationModelMatches({model:device.model,hardware,publicKey},fresh),
    dfuDisconnected:()=>state.flashProgress?.usbDisconnected===true&&state.port===null&&state.generation===generation+1,
    selectedApplicationPort:()=>reconnect?.applicationPort,
    readApplication:async(applicationPort,{timeoutMs=700,signal}={})=>{
      if((applicationPort!==known.port&&applicationPort!==reconnect?.applicationPort)||!isCurrent())fail('The application activation-check context changed.');
      const aborted=()=>Object.assign(new Error('Application activation check was cancelled.'),{name:'AbortError'});
      if(signal?.aborted)throw aborted();
      const link=new SerialLink(applicationPort);let opened=false,closing=null;
      const closeOwned=()=>{if(opened){opened=false;closing=link.close();}return closing;};
      const onAbort=()=>{void closeOwned()?.catch(()=>{});};signal?.addEventListener?.('abort',onAbort,{once:true});
      const assertActive=()=>{if(signal?.aborted)throw aborted();if(!isCurrent())fail('The application activation-check context changed.');};
      try{
        await link.open(115200,{application:true});opened=true;
        assertActive();
        if(expectedRole==='common-cli'){
          const query=async command=>{
            assertActive();
            const reply=cleanCliReply(await link.command(command,450,{framedReply:true}),command);
            assertActive();
            if(!reply)throw Object.assign(new Error('The application has not answered yet.'),{name:'TimeoutError'});
            return reply;
          };
          const key=await query('get public.key');
          if(key.toLowerCase()!==publicKey.toLowerCase())return null;
          const model=await query('board'),role=(await query('get role')).toLowerCase().replace(/[- ]/g,'');
          return {role:'common-cli',publicKey:key,model,catalogRole:role==='roomserver'?'roomServer':role,version:await query('ver')};
        }
        const fresh=await detectMeshCore(link,{timeoutMs:Math.min(700,Math.max(1,Number(timeoutMs)||700))});
        assertActive();
        return fresh;
      }finally{signal?.removeEventListener?.('abort',onAbort);await closeOwned();}
    },
  });
  if(typeof check!=='function')return null;
  return async args=>{
    if(await check(args)!==true||!isCurrent())return false;
    // The regular startup check follows the proof of a returning application.
    // A newly selected port is handled by the explicit reconnect flow.
    if(!reconnect?.applicationPort||reconnect.applicationPort===known.port)known.available=true;
    return true;
  };
}
function ordinaryNrfApplication(pkg){
  return pkg?.architecture==='nrf52'&&pkg.kind==='application'&&pkg.mode===4&&!pkg.erase&&!pkg.expert&&!pkg.destructive&&
    pkg.sdSize===0&&pkg.blSize===0&&pkg.appSize===pkg.payload?.length&&!/(?:with[-_]bootloader|bootloader[-_]updater|^R_)/i.test(pkg.name);
}

// Only the browser's exact granted port can return automatically. Never pick
// another radio by VID/PID, or carry automatic write permission across reloads.
function watchDfuReturn(port,pkg){
  const watch={port,pkg,usb:portId(port),generation:state.generation,sha256:pkg.sha256,item:state.item};
  state.nrfReturn=watch;
  return watch;
}
function sameDfuReturn(watch){
  return watch===state.nrfReturn&&watch.returned&&watch.disconnected&&!state.port&&
    state.generation===watch.generation+1&&watch.port.connected!==false&&portId(watch.port)===watch.usb&&
    state.pkg===watch.pkg&&state.item===watch.item&&watch.sha256===watch.pkg.sha256;
}
async function waitForErasedPort(watch){
  if(!watch.disconnected||watch.returned||state.nrfReturn!==watch)return;
  progress(1,'Erase transfer finished. Waiting for the same USB port to install the application…');
  await new Promise(resolve=>{
    const timer=setTimeout(resolve,5000);
    watch.onReturn=()=>{clearTimeout(timer);resolve();};
  });
  watch.onReturn=null;
}
function checkPendingDfuReturn(){
  const watch=state.nrfReturn;
  if(state.busy||!watch?.expected||watch.expected!==state.verification||!sameDfuReturn(watch))return;
  state.nrfReturn=null;
  void operation(()=>inspectDfuReturn(watch.port,watch.expected),{resumeWorkflow:false});
}
async function inspectDfuReturn(port,expected){
  const generation=state.generation,pkg=state.pkg;
  const current=()=>state.verification===expected&&state.generation===generation&&port.connected!==false&&
    (!state.port||state.port===port)&&state.pkg===pkg&&dfuIds.has(portId(port));
  const assertCurrent=()=>{if(!current())fail('The DFU connection changed. No write was sent.');};
  assertCurrent();
  const report=await readUsbLoader(port,assertCurrent);
  assertCurrent();
  const info=report?.info;
  if(info)cacheDfuSummary(report,'USB');
  const comparable=info?.image?.size && pkg?.payload && pkg.kind==='application' && !pkg.erase && pkg.sha256===expected.sha256;
  const matches=comparable && info.image.size===pkg.payload.length && info.image.crc===crc32(pkg.payload);
  const reason=info?.bootLoop?'The bootloader detected repeated startup failures.':
    info?.low?'Connect stable power before retrying.':info&&!info.idle?'An update is still in progress. Keep power connected.':
    info?.image?.kind==='erase'?'The factory erase utility is still installed.':
    info?.image?.kind==='staged'?'The bootloader update is still pending.':
    info?.image?info.image.text:
    info&&!info.available.includes('current')?'No bootable application was found.':
    'Application startup is unverified. The installed image may be an erase utility.';
  const detail='The radio returned to DFU. '+reason+(comparable?
    (matches?' Size and checksum match the intended application.':' The installed bytes differ from the intended application.'):'');
  log('After '+expected.name+' · '+detail+' '+[info?.text,info?.profile?.text,info?.image?.text,report?.failure&&report.diagnostics].filter(Boolean).join(' · '));
  closeFlashResult();
  if(matches){
    notice(detail+' Copy the support report before retrying. No erase or write was sent.',true);
    return;
  }
  const match=info?.profile&&resolveDfuProfile(info.profile,state.bootloaderCatalog?.manifest,state.recoveryCatalog,state.items);
  // A shared DFU profile cannot select a board. It can corroborate the exact
  // catalog item retained from this write for a new, manual review.
  const item=state.item,target=canonicalHardware(expected.hardware||'');
  const compatible=match?.compatible&&target&&(match.hardware?canonicalHardware(match.hardware)===target:
    item?.project==='MeshCore'&&item.action==='flash'&&item.architecture==='nrf52'&&!item.local&&
    state.items.includes(item)&&item.name===pkg?.name&&canonicalHardware(item.hardware)===target&&
    item.bootloaderInfo?.profile===match.id);
  if(!compatible||!info.idle||info.low||info.profile.recovery||!ordinaryNrfApplication(pkg)||pkg.sha256!==expected.sha256||
     pkg.appSize>info.capacity||state.recovery||state.migration||state.espRecovery||state.plan){
    notice(detail+' Check the board, power and application build before retrying. No reset or write was sent.',true);
    return;
  }
  // Restore the exact application to review. This branch must never issue
  // another erase, start an unidentified image, or loop on an unhealthy app.
  state.port=port;state.generation++;state.plan=null;state.handoff=true;
  cacheDfuSummary(report,'USB');
  state.installMode='update';syncInstallMode();$('already-bootloader').checked=true;
  state.finishedFirmware=null;state.backupApproved=null;clearVerification();
  $('port-status').textContent='DFU port';
  state.plan={generation:state.generation,port,sha256:pkg.sha256,installMode:'update',erasePkg:null,returnProfile:info};
  notice(detail+' Review the retained application to retry without another erase.',true);
  progress(0,'Application recovery · '+pkg.name);
}

async function flashPreparedFirmware() {
  assertRadioDefaultsReady();
  assertFirmwareNotCompleted();
  let plan = state.plan;const pkg = state.pkg;
  const settingsPlan=state.radioDefaults?.postFlashPlan||null;
  if (!pkg || !plan || plan.generation !== state.generation || plan.port !== state.port || plan.sha256 !== pkg.sha256) fail('Selection changed; inspect again.');
  if(plan.installMode!==undefined&&plan.installMode!==state.installMode)fail('Installation mode changed; prepare the selected build again before writing.');
  assertInstallModePackage(pkg);
  if(pkg.architecture==='nrf52')requireNrfDfuPort();
  const mergedBackup=wantsMergedCompanionBackup()?state.backupApproved:null;
  const romMac=mergedBackup?mergedCompanionMac(`chip mac: ${plan.mac}`):null;
  if(wantsMergedCompanionBackup()&&(!pkg.merged||mergedBackup?.sourceFirmware!=='esp32-merged-restore'||
      mergedBackup.port!==state.port||mergedBackup.sha256!==pkg.sha256||!romMac||
      (mergedBackup.mergedSourceMac&&mergedBackup.mergedSourceMac!==romMac))){
    fail('A verified saved backup from this USB Companion is required. Prepare the merged install again.');
  }
  if(mergedBackup&&state.mergedPreserve.applicationBytes)requireExpandedCompanionSlots(plan.parts,state.mergedPreserve.applicationBytes);
  const slotPreference=$('esp-write-slot').value||'auto';
  const slots=flashSlotControls(pkg,plan,settingsPlan,slotPreference);
  const slotOption=slots?.options.find(option=>option.value===slots.selection);
  if(slots&&(!slotOption?.available||(!slots.canSelect&&slots.selection!==slots.selected))){
    $('advanced-options').open=true;
    fail(settingsPlan?'Queued USB settings require writing the boot-selected slot. Choose that slot under Advanced options.':'This ESP32 flash plan cannot use the selected slot. Set ESP32 application slot to Automatic under Advanced options.');
  }
  const assertBoardScope=firmwareWriteScope(pkg,plan);
  const installedSoftDevice=selectedNrfSoftDevice();
  const softDeviceWarnings=[nrfSoftDeviceWarning(pkg,installedSoftDevice),nrfSoftDeviceWarning(plan.erasePkg,installedSoftDevice)].filter(Boolean);
  const temporary=selectedRecovery(pkg);
  if(temporary&&!await confirm('Install this temporary allow-all recovery bridge?',`${pkg.name}\nInstalled profile: ${temporary.id}\nInstalled identity retained: ${temporary.installedIdentity}\nSHA-256 ${pkg.sha256}`,recoveryWarning,`RECOVERY ${temporary.id}`))return;
  assertBoardScope();
  const boardCheck=await acknowledgeFirmwareBoard(pkg,assertBoardScope);
  if(plan.erasePkg){await acknowledgeFirmwareBoard(plan.erasePkg,assertBoardScope);assertBoardScope();}
  if(mergedBackup&&!mergedBackup.snapshotName){
    if(state.espRecovery||plan.chunkedRecovery)fail('Use the original backup for this interrupted erase. A new read cannot recover its original contents.');
    const session=state.esp;
    notice('Reading the full flash backup over USB. Keep the radio connected.');
    let bytes;
    try{bytes=await session.backupMergedInstallFlash(fraction=>progress(fraction,`Reading full flash backup (${Math.floor(fraction*100)}%).`));}
    catch(error){
      await closeEsp();
      fail(`The full flash backup could not be verified. Nothing was erased. ${error.message||error}`);
    }
    assertBoardScope();
    if(state.esp!==session||state.backupApproved!==mergedBackup||!wantsMergedCompanionBackup())fail('The selected radio or backup changed during the full flash read.');
    const filename=`meshcore-esp32-backup-${romMac.replaceAll(':','')}-${new Date().toISOString().replace(/[:.]/g,'-')}.zip`;
    const zip=mergedCompanionBackupZip({bytes,mac:romMac,hardware:state.item.hardware,settingsJson:mergedBackup.settingsJson});
    download(filename,zip,'application/zip');
    mergedBackup.snapshotName=filename;
    mergedBackup.snapshotMac=romMac;
    $('backup-summary').textContent=`Full flash and settings backup verified. Check Downloads for ${filename} and keep the ZIP private.`;
    progress(1,'Full flash and settings backup ready.');
  }
  if(mergedBackup?.snapshotMac!==undefined&&mergedBackup.snapshotMac!==romMac)fail('The downloaded backup belongs to a different chip. Nothing was erased.');
  const token = mergedBackup?'MERGED COMPANION BACKUP':pkg.expert ? `WRITE 0x${plan.addresses[0].toString(16)}` : pkg.destructive||plan.erasePkg ? 'WIPE WITHOUT BACKUP' : 'FLASH';
  const slotDetail=slots?.canSelect&&slotPreference!=='auto'?'\nESP32 application slot · '+slotOption.label:'';
  const detail = `${pkg.name}\nSHA-256 ${pkg.sha256}\nBoard check: ${boardCheck.reason}\n${radioDefaultsSummary() ? radioDefaultsSummary()+'\nSource SHA-256 '+state.radioDefaults.sourceSha256+'\n':''}${plan.mac ? 'Verified chip MAC ' + plan.mac : plan.uf2Info || 'Physical board identity is not independently verified.'}${slotDetail}${selectedBootloader(pkg)?(selectedBootloader(pkg).localName?'\nCustom OTAFIX ':'\nOur OTAFIX ')+selectedBootloader(pkg).version+' · '+selectedBootloader(pkg).profile+'\n'+bootloaderReinstallWarning(selectedBootloader(pkg)):''}${plan.erasePkg?'\nERASE FIRST: '+plan.erasePkg.name+'\nSHA-256 '+plan.erasePkg.sha256+'\n'+plan.erasePkg.warnings.join(' '):''}`;
  const providerWarning=wadameshSelected()?(pkg.merged?'Wadamesh TAK standalone installation: this flasher erases the whole chip, including identity, contacts, channels and settings. After startup, configure supported radio/MediaMesh settings in Step 5 or on the device. ':'Wadamesh TAK application update: continue only if this radio already has the matching Wadamesh partition layout. Fitting app slots alone do not prove filesystem compatibility. No Keymind partition expansion or automatic USB settings will run. '):'';
  const bluetoothApproval=state.backupApproved?.sourceFirmware==='meshcore-bluetooth'&&state.backupApproved.port===state.port&&state.backupApproved.sha256===pkg.sha256?state.backupApproved:null;
  const handoffWarning=bluetoothApproval?`Confirm this USB DFU port belongs to the Bluetooth radio (identity ${bluetoothApproval.publicKey.slice(0,12)}). `
    :pkg.architecture==='nrf52'&&(state.handoff||bootloaderApplicationToReinstall(pkg))?'Confirm this is the same physical radio you selected before it restarted. ':'';
  const backupWarning=providerWarning+(mergedBackup?`Check that ${mergedBackup.snapshotName} downloaded and keep it private. This erases the chip and replaces the partition table. After startup the flasher will check the chip MAC before restoring identity and supported settings. Keep this tab and USB connected. `:
    (isMeshtasticMigration()?'Meshtastic will be replaced. Its settings are not backed up or converted to MeshCore. '
      :state.backupApproved?.skipped||(!backupBeforeBootloaderWrite(pkg)&&$('skip-backup').checked)?'No new settings backup was saved. '
      :state.backupApproved?.filename?`Settings backup download started: ${state.backupApproved.filename}. `
      :backupBeforeBootloaderWrite(pkg)&&state.backupApproved?'Check Downloads for the settings backup before proceeding. ':''))+
    handoffWarning;
  if(state.migrationApproval&&(plan.requiresRevisionOverride||plan.chunkedRecovery))fail('The new plan needs an unapproved compatibility override or interrupted-write recovery. Automatic continuation stopped. Inspect and acknowledge it manually.');
  let allowRevisionMismatch=false;
  if(plan.requiresRevisionOverride){if(!await confirm('ESP silicon-revision mismatch',detail+'\n'+(plan.compatibilityWarnings||[]).join('\n'),'The image is not compatible with the verified chip revision, or the constrained revision could not be verified. Force only if you accept that it may not boot. This does not override security, chip-family or flash bounds checks.',plan.revisionOverrideToken||'FORCE CHIP REVISION'))return;allowRevisionMismatch=true;}
  if(plan.chunkedRecovery&&!await confirm('Retry this exact ESP32 write in bounded chunks?',detail,'This retries only the verified same chip/image/addresses, in independent 16 KiB operations with readback. No automatic reconnect, reset or repeated whole-chip erase. At most three user-reselected recovery rounds are allowed.','RETRY IN CHUNKS'))return;
  const bridge=plan.needed&&!plan.verified;
  let approval=state.migrationApproval;
  if(!approval&&bridge&&!state.migration&&!plan.requiresRevisionOverride&&!plan.chunkedRecovery){
    const candidate=new MigrationApproval(pkg,plan,{identity:state.device});
    const scope=`${detail}\nUSB bridge SHA-256 ${plan.bridge_sha256}\nExpanded table SHA-256 ${plan.target_table_sha256}\nOne approval: write and verify bridge → run expansion → verify restored settings/layout on the same MAC → write and verify this exact final firmware → restart and check startup.${boardCheck.requiresOverride?'\nBoard compatibility is not established. After a USB reconnect, the board warning must be acknowledged again before the final firmware write.':''}`;
    if(!await confirm('Expand partitions and finish this firmware update?',scope,backupWarning+[firmwareDowngradeWarning(pkg),...pkg.warnings,...(plan.compatibilityWarnings||[])].filter(Boolean).join(' ')+' The bridge preserves supported identity/settings, not all logs or optional files. Power loss during partition-table replacement can require physical recovery. This approval includes the required restarts, even if automatic finish is off. Keep this tab and power connected. Existing granted USB ports resume automatically; the browser may still require you to choose a new interface. No further Prepare, Flash or Reset presses are needed. Failed checks stop the run without automatic write/reset retries.'+(candidate.identity?.publicKey?'':' No pre-flash public identity is available; final application identity cannot be independently proven.'),'EXPAND AND FLASH'))return;
    if(plan.generation!==state.generation||plan.port!==state.port)fail('Device disconnected or selection changed during confirmation.');
    state.migrationApproval=approval=candidate;state.approvalPort=state.port;state.approvalResetPort=state.port;controls();
  }else if(!approval){
    if(bridge&&!await confirm('Run USB partition expansion first?',`${plan.board} · ${plan.firmware_version} · ${plan.mac}`,'The verified middle firmware preserves supported identity/settings, not all logs or optional files. Power loss during partition-table replacement can require physical recovery. Keep this tab open and re-select the same chip when asked.','EXPAND PARTITIONS'))return;
    const title=mergedBackup?'Erase, flash and restore this Companion?':handoffWarning&&token==='FLASH'?'Confirm this radio and flash?':'Write this firmware?';
    const continuation=plan.erasePkg?'After erase, the selected application installs automatically if the same USB port and bootloader return. ':'';
    if(!await confirm(title,detail,continuation+backupWarning+[...softDeviceWarnings,firmwareDowngradeWarning(pkg),...pkg.warnings,...(plan.compatibilityWarnings||[])].filter(Boolean).join(' ')+' Settings backups exclude firmware/bootloader images, stored messages and runtime logs. Keep power connected. Wrong bootloader firmware may require SWD recovery.',token))return;
  }
  if (plan.generation !== state.generation || plan.port !== state.port) fail('Device disconnected or selection changed during confirmation.');
  if(mergedBackup&&(state.backupApproved!==mergedBackup||!wantsMergedCompanionBackup()))fail('The approved merged backup changed. Review the update again.');
  assertBoardScope();
  if(selectedNrfSoftDevice()!==installedSoftDevice)fail('SoftDevice information changed during confirmation. Review the operation again.');
  if((state.radioDefaults?.postFlashPlan||null)!==settingsPlan)fail('Post-flash settings changed during confirmation. Review the operation again.');
  if(slots&&($('esp-write-slot').value||'auto')!==slotPreference)fail('The ESP32 application slot changed during confirmation. Review the flash plan again.');
  if(slots&&slots.selection!==slots.selected){
    const session=state.esp;if(!session||typeof session.selectSlots!=='function')fail('A verified ESP32 session is required to select application slots.');
    const selectedPlan=await session.selectSlots(pkg,slots.selection);assertBoardScope();
    if(state.esp!==session)fail('ESP32 session changed during slot selection. No write was authorized.');
    state.plan=plan={...selectedPlan,installMode:plan.installMode,generation:plan.generation,port:plan.port,transportMode:plan.transportMode};
  }
  if(approval){if(approval!==state.migrationApproval)fail('Automatic migration approval was stopped.');if(bridge)approval.beginBridge(pkg,plan);else approval.beginFinal(pkg,plan);}
  clearVerification();
  if(settingsPlan&&(!state.postFlashSettingsApproval||state.postFlashSettingsApproval.sha256!==pkg.sha256||state.postFlashSettingsApproval.plan!==settingsPlan))state.postFlashSettingsApproval={sha256:pkg.sha256,plan:settingsPlan,attempted:false};
  state.finishedFirmware=null;
  if(plan.erasePkg){
    const recovery={sha256:pkg.sha256,name:pkg.name,hardware:selectedHardware(),deviceModel:isBootloaderInfo()?null:state.device?.model||null,eraseUrls:state.item?.erase||state.recovery?.eraseUrls||[],phase:'erasing',eraseComplete:false,...(isMeshtasticMigration()?{sourceFirmware:'meshtastic'}:{})};
    const port=state.port,link=new SerialLink(port);
    const watch=watchDfuReturn(port,pkg);
    const checkBeforeErase=pkg.kind==='application'&&pkg.mode===4;
    let before,continueInstall=false,autoResume=false;
    const assertEraseSelection=()=>{
      if(state.port!==port||port.connected===false||state.generation!==watch.generation||state.pkg!==pkg||state.plan!==plan||state.item!==watch.item||selectedHardware()!==recovery.hardware)fail('USB selection changed. Nothing was erased.');
    };
    const beginErase=()=>{
      assertEraseSelection();
      // The final ZIP digest identifies the file only. Keep the profile
      // requirement across retries, port reselection and page reloads.
      if(before?.profile){
        const {version,signed,profile:{hardwareVersion,fwid,flags,recovery:bridge}}=before;
        recovery.returnProfile={version,signed,profile:{hardwareVersion,fwid,flags,recovery:bridge}};
      }
      state.recovery=recovery;persistFlow('recovery','meshfirmware.nrfRecovery');
    };
    try{
      await link.open();
      // Check the final BIN before sending even the erase utility. A ZIP
      // containing a bootloader updater can itself be an oversized app.
      if(checkBeforeErase){
        assertEraseSelection();
        before=(await readNrfDfuInfo(link,{image:false,assertCurrent:assertEraseSelection}))?.info;
        assertEraseSelection();
        if(before?.version>=dfuProfileVersion)state.profileDfuPort=port;
        const installed=[state.device?.bootloaderVersion,state.bootloaderInfo?.port===port&&state.bootloaderInfo.info.version,
          state.nrfSoftDeviceInfo?.port===port&&state.nrfSoftDeviceInfo.version].filter(Boolean);
        if(before?.version>=dfuProfileVersion){
          try{
            const match=checkUsbApplication(pkg,before,recovery.hardware);
            autoResume=dfuIds.has(watch.usb)&&ordinaryNrfApplication(pkg)&&!settingsPlan&&!!match.hardware;
          }catch(error){fail(error.message+' Nothing was erased.');}
        }else{
          // A lost capabilities reply is not evidence of an older loader.
          const legacy=installed.some(v=>['older','non-otafix'].includes(assessBootloaderVersion(v,'2.4.16').status));
          if(state.profileDfuPort===port||(!before?.version&&!legacy)||installed.some(v=>assessBootloaderVersion(v,'2.4.15').status==='newer')){
            fail('Cannot confirm USB DFU capacity. Nothing was erased. Reconnect and try again, or use Update with a matching application-only ZIP. For older loaders, read INFO_UF2.TXT first.');
          }
          if(before&&(!before.idle||before.low||!before.serial||before.signed))fail('The bootloader cannot accept this erase. Nothing was erased.');
          checkNrfApplicationCapacity(pkg,before);
          if(softDeviceWarnings.length)fail('The selected application or erase ZIP does not match the reported SoftDevice. Nothing was erased.');
          if(!await confirm('Older bootloader',pkg.name,'Application compatibility cannot be verified before erasing. Use Update to keep settings. Continue only with the exact matching application.','LEGACY ERASE'))return;
        }
      }
      assertEraseSelection();
      const beforeErase=checkBeforeErase?info=>{
        if(before?.profile){
          if(!sameDfuProfile(before,info))fail('The USB DFU profile changed or timed out. Nothing was erased.');
          checkUsbApplication(pkg,info,recovery.hardware);
        }else if(info){
          if(info.version>=dfuProfileVersion||!info.idle||info.low||!info.serial||info.signed)fail('The bootloader state changed. Check the radio again. Nothing was erased.');
          checkNrfApplicationCapacity(pkg,info);
        }
        beginErase();
      }:null;
      if(!beforeErase)beginErase();
      await withFlashProgress(plan.erasePkg.name,'Preparing erase DFU…',()=>flashNrf(link,plan.erasePkg,progress,{beforeErase}),{sha256:plan.erasePkg.sha256,completionPhase:'erase',nextFirmwareName:pkg.name});
      recovery.eraseComplete=true;
      persistFlow('recovery','meshfirmware.nrfRecovery');
      if(autoResume)await waitForErasedPort(watch);
      continueInstall=autoResume&&sameDfuReturn(watch)&&state.recovery===recovery&&state.installMode===plan.installMode&&
        selectedHardware()===recovery.hardware&&!state.radioDefaults?.postFlashPlan;
    }finally{
      await link.close();
      continueInstall=continueInstall&&sameDfuReturn(watch);
      state.nrfReturn=null;
      if(state.recovery===recovery){
        recovery.phase='reselect-dfu';persistFlow('recovery','meshfirmware.nrfRecovery');
        state.port=null;state.plan=null;state.generation++;$('port-status').textContent='Select same DFU radio';
      }
    }
    if(!continueInstall){
      progress(1,'Erase step finished — MeshCore has not been installed yet. Choose the same radio’s DFU port and follow the highlighted button to install the retained firmware.');
      notice('Erase transfer completed. MeshCore has NOT been installed yet. The original final ZIP remains loaded. Choose the SAME radio’s new DFU serial interface, then follow the highlighted button to install it.');return;
    }
    closeFlashResult();
    state.port=port;recovery.phase='final';$('port-status').textContent='DFU port';
    state.plan=plan={generation:state.generation,port,sha256:pkg.sha256,installMode:state.installMode,erasePkg:null,returnProfile:before};
    log('Same DFU port returned after erase. Checking its profile before installing '+pkg.name+'.');
  }
  if (pkg.architecture === 'uf2') {
    if (hash(pkg.payload)!==pkg.payloadHash) fail('UF2 changed after validation.');
    const liveInfo=await (await (await state.directory.getFileHandle('INFO_UF2.TXT')).getFile()).text(); if(liveInfo.slice(0,2048)!==plan.uf2Info) fail('UF2 drive identity changed.');
    await withFlashProgress(pkg.name,'Copying UF2 firmware; waiting for the drive to finish…',async()=>{
      const handle=await state.directory.getFileHandle('MESHFW.UF2',{create:true}),stream=await handle.createWritable();
      try{await stream.write(pkg.payload);await stream.close();}catch(error){await stream.abort().catch(()=>{});throw error;}
    },{sha256:pkg.sha256});
    progress(1,'UF2 copy completed. Bootloader activation and application startup remain unverified.'); state.plan=null;state.finishedFirmware={sha256:pkg.sha256,verified:false}; notice('UF2 copy completed. A disappearing drive can indicate reboot; it is not proof the intended firmware started.');
  } else if (pkg.architecture === 'esp32') {
    if(plan.needed && !plan.verified) { state.migration={mac:plan.mac,sha256:pkg.sha256,uart:!!plan.uart_completion_status,settled:false,phase:'writing'}; localStorage.setItem('meshfirmware.pendingMigration',JSON.stringify(state.migration)); }
    if(state.backupApproved?.sourceMac&&plan.mac!==state.backupApproved.sourceMac)fail('The prepared chip does not match the Ripple backup. No firmware write was performed.');
    const reconnect=mergedBackup?{dfuPort:null}:null;
    await withFlashProgress(bridge?'USB expansion bridge for '+pkg.name:pkg.name,plan.merged?'Erasing and writing ESP32 firmware...':'Preparing ESP32 transfer and readback...',()=>state.esp.flash(pkg,progress,{allowRevisionMismatch,chunkedRecovery:!!plan.chunkedRecovery}),{keepOpen:!bridge,sha256:bridge?null:pkg.sha256,startupAdvice:bridge?'':firstStartupAdvice(pkg),reconnect}); plan.written = true;
    $('esp-write-slot').value='auto';
    if(approval&&state.migrationApproval===approval){if(bridge)approval.bridgeVerified(pkg,plan);else approval.finalVerified(pkg,plan);}
    state.espRecovery=null;persistEspRecovery();
    if(plan.needed && !plan.verified) {state.migration.phase='written';localStorage.setItem('meshfirmware.pendingMigration',JSON.stringify(state.migration));}
    notice(plan.needed && !plan.verified?'USB bridge write verified. Reset verified ESP32 to run the migration, wait for automatic ROM return, select the same device, then inspect again before the final firmware write.':inactiveEspSlotAdvice(plan)||'Target flash MD5 verified. Use Reset verified ESP32, then check application startup.');
    const requiresStorageLayout=!!(state.migration||approval||plan.needed||plan.verified||mergedBackup);
    if(plan.verified) { state.migration=null; localStorage.removeItem('meshfirmware.pendingMigration'); }
    if(!plan.needed||plan.verified){
      queueVerification(pkg,{requiresStorageLayout});
      if(approval?.identity){state.verification.publicKey=approval.identity.publicKey||null;state.verification.model=approval.identity.model||null;persistFlow('verification','meshfirmware.verifyApplication');}
      if(mergedBackup&&state.verification){
        state.mergedCompanionRestore={sha256:pkg.sha256,mac:romMac,
          hardware:state.item.hardware,archive:mergedBackup.archive,publicKey:mergedBackup.publicKey};
        state.verification.version=state.item.version;
        persistFlow('verification','meshfirmware.verifyApplication');
      }
    }
    if(approval&&state.migrationApproval!==approval){notice('Verified write completed. Automatic continuation was stopped; no next reset or write was sent. Use the manual verification/recovery controls to continue.');return;}
    if((approval||mergedBackup||$('auto-finish').checked)&&!pkg.expert)await finishVerifiedEsp();
  }
  else {
    const port=state.port,generation=state.generation,link=new SerialLink(port);let transferStarted=false;
    const reconnect=pkg.kind==='application'&&!pkg.erase?{dfuPort:port,request:null,applicationPort:null,message:''}:null;
    const activationCheck=nrfApplicationActivationCheck(pkg,reconnect);
    const selected=state.item;
    const watch=ordinaryNrfApplication(pkg)&&dfuIds.has(portId(port))?watchDfuReturn(port,pkg):null;
    const assertReturn=()=>{
      if(state.plan!==plan||state.pkg!==pkg||state.port!==port||state.generation!==generation||
         pkg.sha256!==plan.sha256||state.item!==selected||port.connected===false)fail('The returning DFU selection changed. No application was sent.');
    };
    const checkProfile=(profile,info)=>{
      if(plan.returnProfile){
        assertReturn();
        if(!sameDfuProfile(plan.returnProfile,info))fail('The returning DFU profile changed. No application was sent.');
      }
      const match=resolveDfuProfile(profile,state.bootloaderCatalog?.manifest,state.recoveryCatalog,state.items);
      if(match?.compatible&&match.hardware&&selected?.bootloaderInfo?.profile&&selected.hardware&&
        match.id!==selected.bootloaderInfo.profile&&match.hardware!==selected.hardware){
        fail('The USB bootloader reports '+match.hardware+' but the selected build is for '+selected.hardware+'. Check the radio and USB port. No firmware was sent.');
      }
    };
    try {
      if(plan.returnProfile){
        await link.open(115200,{retryOpen:{assertCurrent:assertReturn,onRetry:()=>progress(0,'Waiting for the returning DFU port…')}});
        assertReturn();
      }else await link.open();
      log('Serial DFU port: '+portId(port));
      try{await withFlashProgress(pkg.name,'Preparing DFU…',()=>{transferStarted=true;return flashNrf(link,pkg,progress,{activationCheck,checkProfile,requireProfile:!!plan.returnProfile});},{completionAdvice:postFlashBleAdvice(pkg,state.item),startupAdvice:firstStartupAdvice(pkg),sha256:pkg.sha256,reconnect});}
      catch(error){
        // A prior ACK is a hint about this port during this one attempt, not
        // proof of board identity, current boot mode, or permission to retry.
        if(transferStarted&&state.port===port&&state.generation===generation&&state.pkg===pkg){
          state.nrfLastAttempt=Object.freeze({port,generation,pkg,sha256:pkg.sha256});
          state.nrfDfuEvidence=null;state.nrfManualDfu=null;
          state.nrfDfuEvidence=captureNrfDfuEvidence({error,port,generation,pkg});
          updateConnectionChoice();
        }
        throw error;
      }
      state.nrfSoftDeviceInfo=null;completeNrfTransfer(pkg);state.nrfDfuEvidence=null;state.nrfLastAttempt=null;state.nrfManualDfu=null;state.nrfDfuHelpVisible=false;$('nrf-dfu-help').hidden=true;
      if(watch)watch.expected=state.verification;
    } finally { await link.close(); state.plan = null; }
    if(reconnect?.request)await reconnect.request;
    const applicationPort=reconnect?.applicationPort;
    if(applicationPort&&state.pkg===pkg&&state.verification?.sha256===pkg.sha256){
      state.port=applicationPort;state.generation++;state.portLabelEvidence=null;
      $('port-status').textContent='Port selected';
      await verifySelectedUsbPort(applicationPort);
    }
  }
}
async function reviewAndFlashSelectedFirmware(){
  if(state.plan?.written)fail('Firmware has already been transferred. Finish the pending reset before starting another update.');
  if(state.plan)return flashPreparedFirmware();
  if(state.verification)fail('Firmware has already been transferred. Use Flash a new device to begin another update, or optionally verify the previous device.');
  assertFirmwareNotCompleted();
  if(state.migrationApproval)fail('An approved automatic update is already in progress.');
  if(!canPrepareSelectedFirmware())fail('Select an exact firmware build and the intended radio\'s USB port first.');
  state.skipBackupForOperation=directFlashSelected();
  try{
    await prepareSelectedFirmware({reviewAfterReconnect:true});
    // A USB handoff, archive choice or cancellation can leave no write plan.
    if(!state.plan)return;
    await flashPreparedFirmware();
  }finally{state.skipBackupForOperation=false;}
}
$('flash').onclick = async () => {
  const backup=state.earlyUsbBackup;
  if(backup?.reading){
    if(!canQueueUsbBackupReview())return;
    const generation=state.generation;
    backup.reviewQueued=true;
    progress($('progress').value,`Review queued · ${backup.message||'Reading settings backup…'}`);controls();
    await backup.task;
    if(state.port!==backup.port||state.device!==backup.device||state.generation!==generation)return;
  }
  return operation(reviewAndFlashSelectedFirmware,{reportStage:'Review or transfer'});
};
async function waitUartMigration() {
  if(!state.migration?.uart || state.migration.settled) fail('No unsettled UART migration is pending.');
  await closeEsp();
  notice('Waiting for the USB-UART bridge to finish restoring settings. No reset will be sent while waiting. Keep power connected.');
  const link=new SerialLink(state.port);
  try { await link.open(); await waitForMigration(link,state.migration.mac); }
  finally { await link.close(); }
  state.migration.settled=true; localStorage.setItem('meshfirmware.pendingMigration',JSON.stringify(state.migration));
  notice('Bridge reports settled. Inspect the same chip again to verify the physical partition table, NVS restoration flags and OTA state before the final write.');
}
$('wait-migration').onclick = ()=>operation(waitUartMigration);
$('recover-bridge').onclick=()=>operation(async()=>{
  if(!state.migration || state.pkg?.architecture!=='esp32' || state.pkg.sha256!==state.migration.sha256) fail('Select the original final firmware for this pending migration.');
  if($('transport-mode').value!=='no_reset') fail('Bridge recovery must connect to an already waiting ROM without any reset. Do not interrupt a running bridge.');
  await closeEsp();const esp=new EspSession(state.port,log);state.esp=esp;
  try {
    const info=await esp.connect('no_reset');if(info.mac!==state.migration.mac)fail('Different physical chip.');
    const recovered=await esp.recoverBridge(state.pkg,{planner:state.planner ||=new BrowserPlanner()});
    state.plan={...recovered,generation:state.generation,port:state.port,written:true};
    notice('Original USB bridge bytes match every target slot. Reset verified ESP32 is available once to start/restart that verified bridge. Final firmware still requires full migration proof.');
  } catch(error) {await closeEsp();throw error;}
});
$('discard-esp-recovery').onclick=()=>operation(async()=>{
  if(!state.espRecovery)fail('No ESP32 retry record is pending.');
  if(!await confirm('Discard the interrupted-write retry record?',`${state.espRecovery.mac}\nImage SHA-256 ${state.espRecovery.sha256}`,'This only discards the browser retry record, not on-device data. It does not undo a partial write. A fresh write requires a new inspection and confirmation. Pending partition-migration state is retained and still must be completed safely.','DISCARD RETRY STATE'))return;
  state.espRecovery=null;persistEspRecovery();await closeEsp();state.port=null;state.generation++;
  notice('ESP retry record discarded; no device commands were sent. Re-select and inspect before a fresh write. '+(state.migration?'The partition migration remains pending; use its original image and a no-reset ROM connection.':''));
});
// Watch only the granted port that just finished a write. One disconnect is
// normal during reset. USB events alone never establish a crash or identity.
function observeEspReconnect(port,connected){
  const watch=state.espStartup;
  if(!watch||watch.expected!==state.verification||port!==watch.port||watch.cycling||
    state.flashProgress||state.migration||state.migrationApproval||state.espRecovery)return;
  if(!connected){watch.disconnected=true;return;}
  if(!watch.disconnected)return;
  watch.disconnected=false;
  const now=Date.now();
  watch.times=watch.times.filter(t=>now-t<15000);
  watch.times.push(now);
  if(watch.times.length<3)return;
  watch.cycling=true;
  $('esp-reconnect-help').hidden=false;
  const message='USB keeps reconnecting. Startup is unverified. Check power and the USB cable before using ESP32 boot-loop recovery. Avoid another erase.';
  log(message);
  if(state.flashResult?.sha256===watch.expected.sha256&&$('flash-progress-dialog').open){
    $('flash-progress-title').textContent='Check radio startup';
    $('flash-progress-warning').textContent=message;
  }
}
async function finishVerifiedEsp(){
  if (!state.plan?.written) fail('No verified write to finish.');
  const standalone=wadameshSelected(),pkg=state.pkg,slotAdvice=inactiveEspSlotAdvice();
  const bridge=state.plan.needed && !state.plan.verified;
  if(bridge) {state.migration.phase='running';localStorage.setItem('meshfirmware.pendingMigration',JSON.stringify(state.migration));}
  const approval=state.migrationApproval,session=state.esp,previousPort=session.port||state.port,transport=state.plan.transportMode||session.connectMode||$('transport-mode').value;
  const physical=chooseConnection({usbInfo:session.port?.getInfo?.()||{}});
  let manualReset=false;
  try{await session.finish(transport!=='default_reset'&&physical.mode!=='default_reset');}
  catch(error){
    if(bridge||approval||!serialControlSignalError(error))throw error;
    manualReset=true;log(error.message);
  }
  await closeEsp();
  const resetAdvice='Flash verified. If the radio has not restarted, press Reset once.';
  if(manualReset&&state.flashResult&&$('flash-progress-dialog').open){
    $('flash-progress-stage').textContent=resetAdvice;
  }
  if(bridge && state.migration?.uart) {
    // External UART bridges remain selected while the ESP32 reboots. Waiting
    // only reads the MAC-bound settled message; it never resets the bridge.
    state.port=previousPort;await waitUartMigration();
    if(approval&&state.migrationApproval===approval)await continueApprovedMigration();
  }
  else if(bridge&&approval&&state.migrationApproval===approval&&(physical.mode==='default_reset'||transport==='usb_reset')){
    // C3/S3 bridges return to ROM themselves even through an external serial
    // adapter. That adapter (or hardware USB-JTAG) may stay enumerated: wait
    // on this exact granted port without another DTR/RTS/watchdog reset.
    state.port=previousPort;await continueApprovedMigration();
  }
  else if(bridge) {state.port=null;state.generation++;$('transport-mode').value='no_reset';$('port-status').textContent='Wait for ROM return';notice(approval?'Expansion bridge started. Waiting for the same granted ROM port; if the browser requires a new permission, choose the same radio with step 1. The final write continues automatically after chip, layout and restoration checks.':'Migration bridge started. Keep power connected, wait for its automatic ROM return, then choose the same USB device and inspect again without resetting it.');}
  else {
    state.port=null;state.generation++;$('already-bootloader').checked=false;
    if(standalone||slotAdvice){
      if(standalone)state.handoff=false;
      clearVerification();state.finishedFirmware={sha256:pkg.sha256,name:pkg.name,...(standalone?{provider:'Wadamesh TAK'}:{}),verified:false,...(slotAdvice?{startupAdvice:slotAdvice}:{})};
      progress(1,manualReset?resetAdvice:slotAdvice?'Selected slot transfer verified; boot selection is unchanged.':'Wadamesh TAK transfer verified; restart requested. Check the device screen.');
      notice(manualReset?resetAdvice:(slotAdvice||WADAMESH_STARTUP_NOTICE)+' No MeshCore startup check or settings commands were sent.');return;
    }
    const merged=pendingMergedCompanionRestore();
    if(!approval&&previousPort&&pkg&&state.verification?.architecture==='esp32'&&state.verification.sha256===pkg.sha256){
      state.espStartup={expected:state.verification,port:previousPort,times:[],disconnected:false,cycling:false};
    }
    if(merged&&state.flashResult&&$('flash-progress-dialog').open){
      $('flash-progress-title').textContent='Firmware written';
      $('flash-progress-warning').textContent='Keep USB connected while the flasher checks startup and restores your backup. If the browser needs you to choose a port, use Reconnect to restore settings.';
    }
    if(manualReset){progress(1,resetAdvice);notice(resetAdvice+(merged?' Then reconnect to restore settings.':' Then reconnect to verify startup.'));return;}
    progress(1,'Firmware transfer verified. Reset requested; application startup has not been checked.');
    notice(merged?'Reset requested. The flasher will check startup and restore the backup when the running application reconnects.':approval?'Reset requested after verified writes. Choose the application port; startup and storage layout will be verified automatically.':'Reset requested after verified writes. Flash a new device, or optionally reconnect the application USB port to verify startup.');
    if(approval&&state.migrationApproval===approval&&(transport==='default_reset'||physical.mode==='default_reset')){state.port=previousPort;await continueApprovedMigration();}
  }
}
$('finish').onclick=()=>operation(finishVerifiedEsp);
const applicationReadyPause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function prepareApprovedFinal(approval,{timeoutMs=180000,retryMs=1000}={}){
  const deadline=Date.now()+timeoutMs;
  while(state.migrationApproval===approval){
    try{await prepareSelectedFirmware({waitForRom:true});return;}
    catch(error){
      if(state.migrationApproval!==approval)return;
      if(!error.romNotReady||Date.now()>=deadline)throw error;
      notice('Waiting for the approved bridge to return to ROM. Only no-reset connection checks are retried; no erase, flash or reset is repeated.');
      await applicationReadyPause(retryMs);
    }
  }
}
async function verifyApprovedStartup(approval,{timeoutMs=120000,retryMs=1000}={}){
  const deadline=Date.now()+timeoutMs;
  while(state.migrationApproval===approval){
    if(!state.port){notice('Waiting for the same radio\'s application USB port. Choose the USB port only if its new interface needs browser permission. Startup checks will continue automatically.');return;}
    try{
      await verifyApplication({automaticApproval:approval});
      if(state.migrationApproval!==approval)return;
      approval.complete();state.migrationApproval=null;state.approvalPort=null;state.approvalResetPort=null;state.approvalResumeRequested=null;
      progress(1,'Expansion and final firmware verified; application startup checked.');return;
    }catch(error){
      if(state.migrationApproval!==approval)return;
      if(!error.applicationNotReady||Date.now()>=deadline)throw error;
      notice('Final firmware write verified. Waiting for the application to answer; only read-only startup checks are retried.');
      await applicationReadyPause(retryMs);
    }
  }
}
async function continueApprovedMigration(){
  const approval=state.migrationApproval;if(!approval)fail('No active automatic migration approval.');
  if(state.pkg?.sha256!==approval.sha256)fail('The approved final firmware changed.');
  if(approval.phase==='waiting-rom'){
    if(!state.port||!state.migration||state.migration.sha256!==approval.sha256||state.migration.mac!==approval.mac)fail('The approved chip migration is not ready to continue.');
    if(state.migration.uart&&!state.migration.settled)fail('The UART bridge has not reported settled; no ROM reset is permitted.');
    // A changed port object is safe to inspect without reset, never safe to
    // reset merely because its descriptor resembles the original UART radio.
    $('transport-mode').value=state.migration.uart&&state.port===state.approvalResetPort?'default_reset':'no_reset';$('already-bootloader').checked=true;
    notice('Verifying the expanded table and restored settings on the approved chip before writing the original final firmware…');
    await prepareApprovedFinal(approval);
    if(state.migrationApproval!==approval)return;
    // beginFinal inside flashPreparedFirmware consumes this exact proof once.
    // A source-layout retry or any unapproved change must never write here.
    if(!state.plan?.verified)fail('Expansion completion is not verified. No automatic bridge retry or final write is permitted.');
    await flashPreparedFirmware();return;
  }
  if(approval.phase==='waiting-application'){
    if(!state.verification||state.verification.sha256!==approval.sha256)fail('The approved application startup record changed.');
    $('already-bootloader').checked=false;await verifyApprovedStartup(approval);return;
  }
  fail('Automatic continuation is not waiting for a USB interface.');
}
async function resumeApprovedPort(port){
  if(!state.migrationApproval||port!==state.approvalPort||!['waiting-rom','waiting-application'].includes(state.migrationApproval.phase))return;
  state.port=port;state.generation++;$('port-status').textContent='Approved radio reconnected';
  await continueApprovedMigration();
}
$('stop-migration-auto').onclick=()=>{
  revokeMigrationAutomation('User stopped automatic continuation. The current operation may finish, but no next automatic write or reset is authorized.');
  notice('Automatic continuation stopped. Any active operation finishes at its safe boundary; pending migration and verified-write records remain available for manual recovery.');controls();
};
$('flash-stop-auto').onclick=()=>{if(state.flashProgress&&state.migrationApproval)$('stop-migration-auto').onclick();};
$('ripple-usb').onclick=()=>operation(async()=>{revealPanel('backups');await captureRippleBackup();});
$('ripple-sd').onclick=()=>{if(!state.busy&&!restoreWorkflowBlocked()){$('ripple-sd-files').value='';$('ripple-sd-files').click();}};
$('ripple-sd-files').onchange=()=>operation(async()=>{
  if(restoreWorkflowBlocked())fail('Finish the pending device operation before adding SD files.');
  const files=$('ripple-sd-files').files;if(!files.length)return;
  const payload=await addRippleSdFiles(files,state.rippleBackup?.archive.payload||null,progress);
  saveRippleBackup(payload);
});
$('ripple-key').onclick=()=>operation(async()=>{
  if(!state.rippleBackup)fail('Create or import a Ripple backup first.');
  const payload=verifyBackup(state.rippleBackup.archive);
  download(`ripple.private_key.${payload.publicKey.slice(0,12)}.hex`,payload.privateKey+'\n','text/plain');
  notice('Verified private key download requested. Keep it private.');
});
$('ripple-files').onclick=()=>operation(async()=>{
  if(!state.rippleBackup)fail('Create or import a Ripple backup first.');
  download('ripple.sd-files.zip',rippleSavedFilesZip(verifyBackup(state.rippleBackup.archive)),'application/zip');
  notice('Original Ripple files downloaded. Copy the ripple folder back to the SD card while the device is off.');
});
$('ripple-wadamesh').onclick=()=>operation(async()=>{
  if(!state.rippleBackup)fail('Create or import a Ripple backup first.');
  const payload=verifyBackup(state.rippleBackup.archive);
  download('meshcore-backup.json',JSON.stringify(wadameshIdentityImport(payload),null,2),'application/json');
  notice('Wadamesh identity import file downloaded. Copy it to the SD card and use Import settings on Wadamesh. This file contains the identity only.');
});
$('wadamesh-usb').onclick=()=>operation(async()=>{revealPanel('backups');await captureBackup({wadamesh:true});});
$('wadamesh-folder').onclick=()=>{if(!state.busy&&!restoreWorkflowBlocked()){$('wadamesh-folder-files').value='';$('wadamesh-folder-files').click();}};
$('wadamesh-folder-files').onchange=()=>operation(async()=>{
  if(restoreWorkflowBlocked())fail('Finish the pending device operation before adding settings files.');
  if(!state.wadameshBackup)fail('Create or import the Wadamesh backup first.');
  const files=$('wadamesh-folder-files').files;if(!files.length)return;
  const saved=state.wadameshBackup;
  const payload=await addWadameshFiles(verifyBackup(saved.archive),files,progress);
  if(state.wadameshBackup!==saved)fail('The selected Wadamesh backup changed. Add its settings folder again.');
  saveWadameshBackup(sealBackup(payload));
});
$('wadamesh-settings').onclick=()=>operation(async()=>{
  if(!state.wadameshBackup)fail('Create or import a Wadamesh backup first.');
  const payload=verifyBackup(state.wadameshBackup.archive);
  const json=JSON.stringify(wadameshSettingsImport(payload),null,2).replace(/[\u007f-\uffff]/g,char=>'\\u'+char.charCodeAt(0).toString(16).padStart(4,'0'));
  download('meshcore-backup.json',json,'application/json');
  notice('Wadamesh settings file downloaded for on-device Import settings. Keep the browser backup for the fuller USB restore.');
});
$('wadamesh-files').onclick=()=>operation(async()=>{
  if(!state.wadameshBackup)fail('Create or import a Wadamesh backup first.');
  download('wadamesh.saved-settings.zip',wadameshFilesZip(verifyBackup(state.wadameshBackup.archive)),'application/zip');
  notice('Original Wadamesh settings files downloaded. Copy back while the device is off, using the same device and storage layout.');
});
$('backup').onclick = () => operation(async () => {
  await captureBackup();
});
$('retry-backup-application').onclick=()=>operation(async()=>{if(await tryBackupApplication())await captureBackup();});
$('quit-backup-dfu').onclick=()=>operation(()=>quitDfuForBackup());
// Forward the real click immediately: the chooser needs fresh user activation.
$('select-backup-application').onclick=()=>state.backupApplicationRequest?$('select-port').onclick():undefined;
$('cancel-backup-application').onclick=()=>{
  if(state.busy)return;
  state.backupApplicationRequest=null;
  notice('Backup attempt cancelled. No firmware was written. You can choose another port or explicitly continue without backup.');controls();
};
function restoreWorkflowBlocked(){return !!(state.migrationApproval||state.migration||state.recovery||state.espRecovery||state.esp||state.plan?.written||state.handoff);}
function bootSlotCommand(link, device, command) {
  const timeoutMs = command.startsWith('ota slot save ') || command.startsWith('ota slots ') ? 120000 : command === 'ota slots' ? 8000 : 30000;
  return device.role === 'common-cli'
    ? link.command(command, timeoutMs, {framedReply:true, replyComplete:completeBootSlotReply})
    : new MeshCore(link, {timeoutMs}).cli(command);
}

async function readPairMode(link, device) {
  const command = 'ota slots pair';
  const raw = cleanCliReply(await bootSlotCommand(link, device, command), command);
  const match = /^PAIR1 (ready|paired) (2[67]000)$/.exec(raw);
  return match ? {mode:match[1], base:parseInt(match[2], 16)} : null;
}

async function probeBootSlots(link, device) {
  try {
    device.bootSlots = await readBootSlots(command => bootSlotCommand(link, device, command));
    device.pairMode = null;
    if (device.role === 'companion' && (device.bootSlots?.active === 'B' || device.bootSlots?.unavailable === 'layout')) {
      try { device.pairMode = await readPairMode(link, device); } catch { /* Older slot firmware. */ }
    }
  } catch {
    device.bootSlots = null;
  }
}

function dualBootDevice() {
  if (continuingDeviceFlow() || restoreWorkflowBlocked() || state.wirelessDraft || state.backupApplicationRequest) return null;
  if (state.port) {
    if (dfuIds.has(portId(state.port)) || $('already-bootloader').checked || currentManualNrfDfu() || currentAcknowledgedNrfDfu()) return null;
    return state.device?.bootSlots ? state.device : null;
  }
  const session = state.bluetooth;
  return session?.link.connected && session.device.bootSlots ? session.device : null;
}

function canRequestDfuBoot() {
  return !!state.port && state.port.connected !== false && dfuIds.has(portId(state.port)) && !continuingDeviceFlow() &&
    !restoreWorkflowBlocked() && !state.flashProgress && !state.wirelessDraft &&
    !state.backupApplicationRequest && !currentNrfLastAttempt() && !state.nrfDfuHelpVisible;
}

function currentDfuBootProbe() {
  const probe = state.dfuBootProbe;
  return probe && probe.port === state.port && probe.generation === state.generation ? probe : null;
}

async function discoverDfuBootOptions() {
  if (!$('advanced-options').open || !canRequestDfuBoot() || currentDfuBootProbe()) return;
  const probe = {port:state.port, generation:state.generation, capabilities:null};
  state.dfuBootProbe = probe;
  const link = new SerialLink(probe.port);
  let opened = false;
  try {
    await link.open(115200);
    opened = true;
    if (currentDfuBootProbe() === probe && canRequestDfuBoot()) {
      probe.capabilities = await readNrfBootCapabilities(link);
      if (probe.capabilities?.current && currentDfuBootProbe() === probe && canRequestDfuBoot()) {
        await readUsbRecovery(probe, link);
      }
    }
  } catch {
    // Unavailable or older bootloaders can still use the normal flashing workflow.
  } finally {
    if (opened) await link.close();
  }
}

function invalidateUsbRecovery(probe) {
  if (currentDfuBootProbe() !== probe) return;
  state.dfuSummary=null;
  probe.capabilities.available = [];
  probe.report = '';
  probe.summary = 'Could not confirm the bootloader. Check the USB connection and try again.';
  $('usb-dfu-details').open = true;
  clearDfuPreset();
}

async function readUsbRecovery(probe, link) {
  const report = await readNrfDfuInfo(link);
  if (currentDfuBootProbe() !== probe || !canRequestDfuBoot()) return;
  // A missing reply after a successful read is not legacy slot support.
  if ((!report && probe.info) || (probe.info?.profile && !report?.info.profile)) {
    invalidateUsbRecovery(probe);
    return;
  }
  probe.info = report?.info;
  if (!report) state.dfuSummary=null;
  probe.report = report ? reportDfuRecovery(report) : 'Older bootloaders may only support startup controls.';
  probe.summary = recoverySummary(report?.info);
  if (report) probe.capabilities.available = report.info.available;
  const options = report?.info || {available:probe.capabilities.slots ? ['current','A','B'] : ['current']};
  showSavedBootOptions($('usb-dfu-details'), options);
  log('USB DFU · ' + probe.report);
}

$('read-usb-dfu-info').onclick = () => operation(async () => {
  const probe = currentDfuBootProbe();
  if (!probe?.capabilities?.current || !canRequestDfuBoot()) return;
  const link = new SerialLink(probe.port);
  let opened = false;
  try {
    await link.open(115200);
    opened = true;
    if (currentDfuBootProbe() !== probe || !canRequestDfuBoot()) return;
    await readUsbRecovery(probe, link);
  } catch (error) {
    invalidateUsbRecovery(probe);
    throw error;
  } finally {
    if (opened) await link.close();
  }
}, {scrollNextStep:false, resumeWorkflow:false});

function supportsDfuBoot(slot, capabilities) {
  if (slot === 'current' && currentImageBlocked()) return false;
  if (capabilities?.available) return capabilities.available.includes(slot);
  return slot === 'current' ? !!capabilities?.current : (slot === 'A' || slot === 'B') && !!capabilities?.slots;
}

async function requestDfuBoot(slot) {
  if (!canRequestDfuBoot()) fail('Choose an idle nRF52 DFU port to start firmware.');
  const probe = currentDfuBootProbe();
  if (!supportsDfuBoot(slot, probe?.capabilities)) fail('The connected bootloader has not reported support for this boot option.');
  if(slot==='current'&&(!await confirmDfuImageStart()||currentDfuBootProbe()!==probe))return;
  const port = state.port, generation = state.generation, link = new SerialLink(port);
  let sent = false, opened = false;
  try {
    await link.open(115200);
    opened = true;
    if (currentDfuBootProbe() !== probe || !canRequestDfuBoot()) fail('The selected DFU connection changed.');
    if (probe.info) {
      const latest = await readNrfDfuInfo(link,{image:false});
      if (!sameDfuProfile(probe.info, latest?.info) || !latest.info.available.includes(slot)) {
        invalidateUsbRecovery(probe);
        fail('The bootloader or available firmware changed. Check the radio again.');
      }
    }
    if (state.port !== port || state.generation !== generation || !canRequestDfuBoot() || !supportsDfuBoot(slot, currentDfuBootProbe()?.capabilities)) fail('The selected DFU connection changed.');
    state.plan = state.backupApproved = state.nrfPrepareResume = null;
    sent = true;
    await bootNrfApplication(link, slot);
  } catch (error) {
    if (!sent || !/disconnect|network|device.*lost|not.*open/i.test(error.name + ' ' + error.message)) throw error;
  } finally {
    if (opened) await link.close();
  }
  const target = slot === 'current' ? 'the installed firmware' : 'saved slot ' + slot;
  notice('Requested ' + target + '. Reconnect the application USB port to check the running firmware.');
}

for (const slot of ['current', 'A', 'B']) {
  $('dfu-boot-' + slot).onclick = () => operation(() => requestDfuBoot(slot), {resumeWorkflow:false});
}

function syncDfuBootButtons(capabilities) {
  for (const slot of ['current', 'A', 'B']) {
    const button = $('dfu-boot-' + slot);
    button.hidden = !supportsDfuBoot(slot, capabilities);
    button.disabled = button.hidden || state.busy;
  }
}
function updateDualBootControls() {
  const idle = canRequestDfuBoot(), probe = currentDfuBootProbe();
  const capabilities = idle && probe?.capabilities;
  $('dfu-boot-menu').hidden = !capabilities?.current;
  $('usb-dfu-status').textContent = probe?.summary || '';
  $('usb-dfu-info').textContent = probe?.report || '';
  $('dfu-boot-button-hint').hidden = !capabilities?.button || !supportsDfuBoot('B', capabilities);
  syncDfuBootButtons(capabilities);
  if (idle && !state.busy && !probe && $('advanced-options').open) {
    // Render first. Serial access shares the lock used for flashing and verification.
    // A background probe must not start a scroll, or cancel one queued by the user’s last step.
    Promise.resolve().then(() => operation(discoverDfuBootOptions, {scrollNextStep:nextStepScroller.pending, resumeWorkflow:false}));
  }
  const device = dualBootDevice();
  $('dual-boot').hidden = !device;
  if (!device) return;
  const slots = device.bootSlots;
  const canAdapt = slots?.unavailable === 'layout' && device.role === 'companion' && device.pairMode?.mode === 'ready';
  $('slot-adapt').hidden = !canAdapt;
  $('slot-adapt').disabled = state.busy;
  if (!slots) { $('mt-pair').hidden = true; return; }
  const alphaName = device.role === 'companion' && slots.active === 'B' ? trackerAlphaFile(device.model) : null;
  const canPair = device.role === 'companion' && slots?.active === 'B' && device.pairMode;
  $('mt-pair').hidden = !canPair;
  $('mt-alpha').hidden = !alphaName;
  $('mt-select').hidden = device.pairMode?.mode !== 'ready';
  $('mt-remove').hidden = device.pairMode?.mode !== 'paired';
  $('mt-remove').disabled = state.busy;
  $('mt-filename').textContent = alphaName || '';
  $('mt-import').disabled = state.busy;
  const layoutMismatch = slots.unavailable === 'layout';
  for (const slot of ['A', 'B']) $(`boot-slot-row-${slot}`).hidden = layoutMismatch || !!slots.storage;
  $('slot-storage-actions').hidden = !slots.storage;
  if (slots.storage) {
    const mib = bytes => `${Number((bytes / 1048576).toFixed(2))} MiB`;
    const messages = {
      unchecked: 'Check the external storage for space to save two firmware builds.',
      ready: `${mib(slots.free)} available. Reserve ${mib(slots.slotBytes)} per slot for stored firmware.`,
      owned: slots.loader ? 'Firmware storage is reserved. Reconnect to read the saved builds.' : 'Firmware storage is reserved. Install a slot-capable bootloader to switch builds.',
      occupied: 'The chip contains existing data. The flasher preserved it.',
      full: 'There is too little free space for two firmware slots.',
      unavailable: 'The radio could not verify usable external storage.',
    };
    $('dual-boot-current').textContent = messages[slots.storage];
    $('slot-storage-setup').hidden = slots.storage !== 'ready';
    $('slot-storage-check').disabled = $('slot-storage-setup').disabled = state.busy;
    return;
  }
  if (layoutMismatch) {
    $('dual-boot-current').textContent = canAdapt
      ? 'The saved slots use a different journal location. Back up your settings first. The radio can check and update a compatible slot list.'
      : 'These firmware slots were saved with a different flash layout. Reinstall the firmware that created them to use them again.';
    return;
  }
  const otherSlot = slots.active === 'A' ? 'B' : 'A';
  $('dual-boot-current').textContent = slots.active === '-'
    ? 'Save the running firmware to a slot before switching versions.'
    : `Running firmware matches slot ${slots.active}.${slots[otherSlot] === '-' ? ` After installing another version, save it to slot ${otherSlot}.` : ''}`;
  for (const slot of ['A', 'B']) {
    const occupied = slots[slot] !== '-';
    $(`boot-slot-${slot}`).textContent = `Slot ${slot} · ${occupied ? slots[slot] : 'Empty'}`;
    const save = $(`save-slot-${slot}`), start = $(`start-slot-${slot}`);
    save.hidden = device.pairMode?.mode === 'paired' || !canChangeBootSlot(slots, 'save', slot);
    start.hidden = !canChangeBootSlot(slots, 'boot', slot);
    save.disabled = start.disabled = state.busy;
  }
}
$('advanced-options').addEventListener('toggle', () => {
  if ($('advanced-options').open && !state.busy && !currentDfuBootProbe()?.capabilities?.current) state.dfuBootProbe = null;
  updateDualBootControls();
});

async function handleBootSlot(action, slot) {
  const device = dualBootDevice();
  if (!device) fail('Reconnect to a radio with available firmware slots.');
  const expected = device.bootSlots, port = state.port, generation = state.generation;
  const session = port ? null : state.bluetooth;
  const current = () => {
    if ((port ? state.port !== port || state.generation !== generation : state.bluetooth !== session || !session.link.connected) ||
        continuingDeviceFlow() || restoreWorkflowBlocked() || state.wirelessDraft || state.backupApplicationRequest) {
      fail('The radio connection changed. Reconnect and review its firmware slots.');
    }
  };
  const observed = slots => { device.bootSlots = slots; updateDualBootControls(); };
  const execute = async link => {
    current();
    if (port) {
      const identified = await readApplication(link, {reportOnly:true});
      current();
      if (identified.publicKey !== device.publicKey || identified.role !== device.role) fail('The radio identity changed. Reconnect and review its firmware slots.');
    }
    if (action === 'check' || action === 'setup') {
      notice(action === 'check' ? 'Checking external storage…' : 'Reserving firmware slots…');
      return checkSlotStorage({action, expected, current, observed, send:command => bootSlotCommand(link,device,command)});
    }
    if (action === 'adapt') {
      if (expected.unavailable !== 'layout' || device.pairMode?.mode !== 'ready') fail('Reconnect and check the saved slots.');
      if (await choose('Update the saved slot list?', 'Keep both images and move the slot list to the current layout if compatible. Back up settings before continuing.',
           [['cancel','Cancel'],['adapt','Update slot list']]) !== 'adapt') return 'cancelled';
      current();
      const send = command => bootSlotCommand(link, device, command);
      const mode = await readPairMode(link, device);
      current();
      if (mode?.mode !== 'ready' || mode.base !== device.pairMode.base || (await readBootSlots(send))?.unavailable !== 'layout')
        fail('The slots changed. Reconnect and check both images.');
      current();
      const command = 'ota slots setup';
      const result = cleanCliReply(await send(command), command);
      current();
      await probeBootSlots(link, device);
      current();
      observed(device.bootSlots);
      if (!device.bootSlots?.active || !/^(?:OK journal ready$|SLOTSPACE1 state=owned )/.test(result))
        fail('Could not verify the slot list. Reconnect with the firmware that saved it.');
      notice('Slot list updated. Check both saved images before restarting.');
      return 'adapted';
    }
    if (action === 'import-mt' || action === 'remove-pair') {
      const mode = await readPairMode(link, device);
      current();
      if (!mode || mode.mode !== device.pairMode?.mode || mode.base !== device.pairMode.base || expected.active !== 'B') {
        fail('Reconnect to a compatible Full Companion with MeshCore saved in B.');
      }
      const read = () => readBootSlots(command => bootSlotCommand(link,device,command));
      if (action === 'remove-pair') {
        if (mode.mode !== 'paired' || expected.A === '-') fail('No app pair is active.');
        if (await choose('Remove A and its settings?', 'This deletes the saved entry for ' + expected.A +
            ' and its private settings and cache. Back up the app first. MeshCore stays in B.',
            [['cancel','Cancel'],['remove','Remove A and settings']]) !== 'remove') return 'cancelled';
        current();
        const command = 'ota slots unpair ' + expected.A + expected.B;
        const reply = cleanCliReply(await bootSlotCommand(link,device,command), command);
        current();
        if (reply !== 'OK removed A') fail('The radio refused removal. Reconnect and check both slots.');
        await probeBootSlots(link, device);
        current();
        observed(device.bootSlots);
        notice('A and its settings were removed. Reconnect to check the slot layout.');
        return 'removed';
      }
      if (mode.mode !== 'ready') fail('Back up and remove the existing pair first.');
      const file = $('mt-uf2').files?.[0];
      if (!file || file.size > 2 * (0xd3000 - mode.base)) fail('Select an application-only UF2 that fits this board.');
      const pinned = !!trackerAlphaFile(device.model) && $('mt-pin').checked;
      const candidate = pairedAppImage(device.model, new Uint8Array(await file.arrayBuffer()), expected, mode.base, pinned);
      current();
      if ([expected.A, expected.B].includes(candidate.hash.slice(0,8))) fail('That firmware is already saved.');
      const replace = expected.A === '-' ? 'Slot A is empty.' : 'This replaces ' + expected.A + ' in A.';
      const caution = candidate.known ? 'Verified Meshtastic alpha for this tracker.' :
        'The board cannot be verified from the UF2. Confirm it is built for this exact model and preserves external storage and the reserved internal pages. Incompatible firmware can erase both apps and settings.';
      if (await choose('Save app to A?', [device.model, file.name, candidate.image.length + ' bytes at 0x' + mode.base.toString(16),
            'SHA-256 ' + candidate.hash, caution, replace, 'MeshCore stays in B. Keep power connected.'].join('\n'),
          [['cancel','Cancel'],['save','Confirm compatibility and save']]) !== 'save') return 'cancelled';
      current();
      const fresh = await read();
      current();
      if (fresh?.active !== 'B' || fresh.A !== expected.A || fresh.B !== expected.B) fail('The slots changed. Reconnect and check both images.');
      const radio = new MeshCore(link, {timeoutMs:10000});
      const request = async (frame,code) => {
        radio.timeoutMs = [0x21,0x23].includes(frame[1]) ? 300000 : 10000;
        try { return await radio.request(frame,code); }
        catch(error) {
          if (error.meshcoreCommand === 0x4b) fail('The radio refused the import. Check the Dual Full build, OTAFIX 2.4.26 and free settings space. Reconnect and read the slots again.');
          throw error;
        }
      };
      await withFlashProgress(file.name,'Verifying MeshCore in B',async record => {
        await sendBluetoothSlotTrial(candidate,{request,current,progress:(n,total)=>{
          record(n,total);progress(n/total,'Saving app to A');
        },beforeFinish:async()=>progress(1,'Verifying the saved image')});
        const after = await read();
        current();
        device.pairMode = await readPairMode(link, device);
        current(); observed(after);
        if (device.pairMode?.mode !== 'paired' || after?.active !== 'B' || after.B !== expected.B || after.A !== candidate.hash.slice(0,8)) fail('Reconnect to check the saved images before restarting.');
      },{keepOpen:false});
      $('mt-uf2').value = '';
      notice('App saved in A. Choose Restart into A. Select B from idle USB DFU to return to MeshCore.');
      return 'imported';
    }
    const changed = await changeBootSlot({
      action, slot, expected, current, observed,
      confirmReplace: async () => (await choose(`Replace firmware in slot ${slot}?`,
        `The running firmware will replace image ${expected[slot]} saved in slot ${slot}.`,
        [['cancel','Cancel'],['continue','Replace saved firmware']])) === 'continue',
      send: command => {
        if (command.startsWith('ota slot save ')) notice(`Saving the running firmware to slot ${slot}…`);
        return bootSlotCommand(link, device, command);
      },
    });
    if (changed === 'saved' && slot === 'B' && device.role === 'companion') {
      device.pairMode = null;
      try { device.pairMode = await readPairMode(link, device); } catch { /* Older Companion. */ }
      current();
      updateDualBootControls();
    }
    return changed;
  };
  const result = await (port ? linkOperation(execute) : execute(session.link));
  if (result?.storage) notice(result.storage === 'owned' ? 'Firmware slots reserved.' : 'Storage check complete.');
  if (result === 'saved') {
    if (slot === 'B' && device.pairMode?.mode === 'ready') {
      notice('MeshCore saved in B. Select a compatible application UF2 to save in A.');
    } else notice(`Running firmware saved to slot ${slot}.`);
  }
  if (result === 'rebooting') {
    observed(null);
    notice(`Restart requested for slot ${slot}. Reconnect once the radio starts.`);
  }
}
$('slot-adapt').onclick = () => operation(() => handleBootSlot('adapt'), {scrollNextStep:false});
$('mt-remove').onclick = () => operation(() => handleBootSlot('remove-pair'), {scrollNextStep:false});
$('mt-import').onclick = () => operation(() => handleBootSlot('import-mt'), {scrollNextStep:false});
for (const action of ['check', 'setup']) {
  $(`slot-storage-${action}`).onclick = () => operation(() => handleBootSlot(action), {scrollNextStep:false});
}

for (const slot of ['A', 'B']) {
  $(`save-slot-${slot}`).onclick = () => operation(() => handleBootSlot('save', slot), {scrollNextStep:false});
  $(`start-slot-${slot}`).onclick = () => operation(() => handleBootSlot('boot', slot), {scrollNextStep:false});
}
function quickSettingsBlocked(){return restoreWorkflowBlocked()||!!state.verification;}
let commonPresetsLoaded=false,commonPresetChosen=false,nodeLocationMap=null;
function selectedCommonPreset(){
  return state.radioPresets?.find(preset=>preset.id===$('quick-radio-preset').value);
}
function refreshCommonRadioPreset(){
  if(!commonPresetsLoaded)return;
  const {suggestions,basis}=refreshRadioPresetSuggestions('quick-radio-preset','quick-radio-preset-location');
  const suggested=suggestions[0];
  if(!commonPresetChosen)$('quick-radio-preset').value=suggested?.id??'';
  const hint=$('quick-radio-preset-location');
  if(suggested)hint.textContent=`Suggested ${suggested.title} using ${basis}. Confirm the preset used by your local mesh.`;
  if(state.radioPresetsWarning)hint.textContent+=' '+state.radioPresetsWarning;
  updateQuickSettingsControls();
}
async function showCommonRadioPresets(){
  if(!state.radioPresets){
    $('quick-radio-preset-location').textContent='Loading community radio presets…';
    const loaded=await loadRadioPresets();
    if(!state.radioPresets){
      state.radioPresets=loaded.presets;
      state.radioPresetsSource=loaded.source;
      state.radioPresetsWarning=loaded.warning;
    }
  }
  setRadioPresetOptions('quick-radio-preset',state.radioPresets,new Option('Choose a preset',''));
  commonPresetsLoaded=true;refreshCommonRadioPreset();
}
function quickSetupCoordinates(){
  return {lat:$('quick-node-latitude').value,lon:$('quick-node-longitude').value};
}
async function toggleNodeLocationMap(){
  const panel=$('quick-node-map-panel'),button=$('quick-node-map-toggle');
  panel.hidden=!panel.hidden;button.setAttribute('aria-expanded',String(!panel.hidden));
  if(panel.hidden)return;
  try{
    if(!nodeLocationMap){
      const {createNodeLocationMap}=await import('./node-location-map.js');
      if(panel.hidden||nodeLocationMap)return;
      const {lat,lon}=quickSetupCoordinates();
      nodeLocationMap=createNodeLocationMap($('quick-node-map'),{
        center:advertisedPoint(lat,lon),approximate:presetIpLocation,
        onPick:point=>{
          if(state.busy)return;
          $('quick-node-latitude').value=point.lat.toFixed(6);
          $('quick-node-longitude').value=point.lon.toFixed(6);
        },
        onTileError:()=>notice('Map tiles are unavailable. You can still enter latitude and longitude.'),
      });
    }
    nodeLocationMap.resize();
  }catch{
    panel.hidden=true;button.setAttribute('aria-expanded','false');
    notice('The map could not load. You can still enter latitude and longitude.',true);
  }
}
async function withLiveRadioSettings(callback){
  requireMeshCoreApplication();
  if(!state.port||quickSettingsBlocked())fail('Choose the radio’s running USB application before changing settings.');
  const port=state.port,generation=state.generation,key=state.device?.publicKey;
  const isCurrent=()=>state.port===port&&state.generation===generation&&!quickSettingsBlocked();
  const assertCurrent=()=>{if(!isCurrent())fail('The selected radio changed. No further settings were sent.');};
  await linkOperation(async link=>{
    const device=await readApplication(link);assertCurrent();requireMeshCoreApplication();
    if(!['common-cli','companion'].includes(device.role)||!/^[a-f0-9]{64}$/i.test(device.publicKey||'')||
      key&&device.publicKey.toLowerCase()!==key.toLowerCase())fail('Could not confirm the selected MeshCore application identity.');
    const companion=device.role==='companion'?new MeshCore(link):null;
    const request=async command=>{
      assertCurrent();
      const reply=await (companion?companion.cli(command):link.command(command,1200,{framedReply:true}));
      assertCurrent();return reply;
    };
    const report=message=>{assertCurrent();state.quickSettingsMessage={port,generation,text:message};notice(message);};
    await callback({device,companion,request,isCurrent,assertCurrent,report,link});
  });
}
function supportsRadioClock(device){
  return ['common-cli','companion'].includes(device?.role)&&!isNonMeshCore(device)&&!isRunningWadameshTak(device);
}
function clockOptions(link,device,networkClock,assertCurrent){
  return {
    companion:device.role==='companion'?new MeshCore(link,{timeoutMs:1500}):null,
    command:command=>link.command(command,800,{framedReply:true}),assertCurrent,networkClock,
  };
}
async function checkConnectedRadioClock(link,device,{synchronize=false,assertCurrent}={}){
  if(!supportsRadioClock(device))return;
  const port=state.port,generation=state.generation;
  const current=()=>state.port===port&&state.generation===generation&&state.device===device;
  const assertClockCurrent=assertCurrent||(()=>{if(!current())fail('The selected radio changed during the clock check.');});
  if(state.quickClockReconnect)state.quickClockReconnect=null;
  try{
    const networkClock=await getNetworkClock();
    const options=clockOptions(link,device,networkClock,assertClockCurrent);
    const result=await (synchronize?syncRadioClock(options):checkRadioClock(options));
    if(current())state.quickClock={port,device,...result};
    if(result.status==='synced')log('Radio clock synchronized to network time.');
  }catch(error){
    if(current())state.quickClock={port,device,status:'retry',message:error.message};
  }
}
async function requestRadioClockReset(link,device,assertCurrent){
  assertCurrent();
  const pending={port:state.port,device};
  let reply;
  try{
    reply=await link.command('clkreboot',1000,{framedReply:true,onWritten:()=>{
      state.quickClockReconnect=pending;
      log('> clkreboot');
    }});
  }catch(error){
    // A successful reset can drop USB before the read completes.
    if(state.quickClockReconnect!==pending||state.port===pending.port&&pending.port.connected!==false){
      if(state.quickClockReconnect===pending)state.quickClockReconnect=null;
      throw error;
    }
  }
  const response=cleanCliReply(reply,'clkreboot');
  if(response&&!/^OK(?:[ .-]|$)/i.test(response)){
    state.quickClockReconnect=null;
    fail('The firmware rejected the clock reset command.');
  }
  notice('Clock reset requested. Reconnect the same node over USB, then select Sync clock.');
}
async function runQuickClock(resetRequested){
  const port=state.port,generation=state.generation;
  try{
    const networkClock=await getNetworkClock();
    await withLiveRadioSettings(async({link,device,assertCurrent})=>{
      if(!supportsRadioClock(device))fail('Clock sync requires a supported MeshCore application.');
      const options=clockOptions(link,device,networkClock,assertCurrent);
      const checked=await checkRadioClock(options);
      state.quickClock={port:state.port,device,...checked};
      if(checked.status==='ahead'&&resetRequested&&device.role==='common-cli'){
        await requestRadioClockReset(link,device,assertCurrent);
      }else if(checked.status==='behind'){
        const result=await syncRadioClock(options,checked);
        state.quickClock={port:state.port,device,...result};
        log('Radio clock synchronized to network time.');
      }
    });
  }catch(error){
    if(port&&state.port===port&&state.generation===generation&&!state.quickClockReconnect)state.quickClock={port,device:state.device,status:'retry',message:error.message};
    throw error;
  }
}
function quickClockResult(){
  return state.quickClock?.port===state.port&&state.quickClock?.device===state.device?state.quickClock:null;
}
function updateQuickClockControls(blocked,wadamesh){
  const button=$('quick-clock-sync'),status=$('quick-clock-status');
  const result=quickClockResult(),ahead=result?.status==='ahead';
  const reset=ahead&&state.device?.role==='common-cli';
  const synchronized=['in-sync','synced'].includes(result?.status);
  const reconnect=state.quickClockReconnect;
  const awaitingReconnect=reconnect&&(!state.port||state.port===reconnect.port&&state.device===reconnect.device);
  $('quick-clock').hidden=wadamesh||!!state.device&&!supportsRadioClock(state.device);
  button.textContent=synchronized?'Clock is already in sync':reset?'Reset clock & reboot':'Sync clock';
  button.disabled=blocked||wadamesh||synchronized||!!awaitingReconnect;
  const precision=result?.precision==='minute'?' The firmware reports hours and minutes.':'';
  status.textContent=awaitingReconnect?'Clock reset requested. Reconnect the same node over USB, then select Sync clock.'
    :result?.message?result.message
    :reset?'The node clock is ahead. Resetting it restarts the node. Reconnect the same node and select Sync clock to set the time.'+precision
    :ahead?'The node clock is ahead. This Companion firmware has no USB clock reset command.'
    :result?.status==='synced'?'Clock set and checked against network time.'+precision
    :synchronized?'The node clock agrees with network time within the firmware’s precision.'+precision
    :result?.status==='behind'?'The node clock is behind network time.'+precision
    :state.port?'Checks the node against network time.':'Connect the node’s application USB port to sync its clock.';
}
function invalidateSetupBackup(){
  discardEarlyUsbBackup();
  clearBackupJson();state.backup=null;state.backupApproved=null;state.nrfPrepareResume=null;
}
async function applyCommonRadioPreset(){
  const selected=selectedCommonPreset();if(!selected)fail('Choose a radio preset first.');
  commonPresetChosen=true;
  const {frequencyHz,bandwidthHz,spreadingFactor,codingRate}=selected;
  const plan=createPostFlashSettingsPlan({primary:{enabled:true,frequencyHz,bandwidthHz,spreadingFactor,codingRate}});
  await withLiveRadioSettings(async({device,companion,request,isCurrent,assertCurrent,report})=>{
    const approved=await confirm('Apply this radio preset?',radioPresetLabel(selected),
      'Confirm these radio values match your local mesh. Some firmware needs a manual restart to use the saved values.','APPLY SETTINGS',{primaryAction:true});
    assertCurrent();if(!approved)return;
    if(selectedCommonPreset()!==selected)fail('The selected radio preset changed. Review it again.');
    const transport=companion?createPostFlashCompanionRequest(companion,device,{isCurrent}):request;
    let restartRequired=false;
    const result=await applyPostFlashSettings(plan,{isCurrent,log,request:async command=>{
      const write=command.startsWith('set radio ');
      if(write){invalidateSetupBackup();log(`> ${command}`);}
      const reply=await transport(command);
      if(write&&cleanCliReply(reply,command)==='OK - reboot to apply'){restartRequired=true;return 'OK';}
      return reply;
    }});
    if(!result.complete)fail([...result.errors,...result.skipped].map(row=>row.reason).join(' ')||'The radio preset could not be verified.');
    report(result.applied[0]?.unchanged?'The radio already matches the selected preset.':
      `Radio preset saved and read back. ${restartRequired?'Restart the radio to apply it.':''}`.trim());
  });
}
async function saveQuickNodeSetup(action){
  const steps=nodeSetupSteps(action,{...quickSetupCoordinates(),owner:$('quick-owner-info').value});
  await withLiveRadioSettings(async({device,companion,request,assertCurrent,report})=>{
    if(action==='cascadia'&&device.catalogRole!=='repeater')fail('Cascadia repeater defaults require a running repeater.');
    if(action==='owner'&&device.role!=='common-cli')fail('Owner info requires an infrastructure radio.');
    const title=action==='location'?'Save this advertised location?':action==='owner'?'Save this owner info?':'Apply Cascadia repeater defaults?';
    const warning=action==='cascadia'?'Changes the repeater’s own adverts. Settings are read back after saving.':'Other mesh users may be able to see this information.';
    const review=async changes=>{
      const details=changes.map(({step,before})=>`${step.label}\nCurrent: ${nodeSetupValue(step,before)}\nNew: ${nodeSetupValue(step,step.value)}`).join('\n\n');
      const accepted=await confirm(title,details,warning,'APPLY SETTINGS',{detailLines:true,primaryAction:true});
      assertCurrent();return accepted;
    };
    if(action==='location'&&companion){
      const result=await saveCompanionLocation({steps,companion,publicKey:device.publicKey,assertCurrent,review,beforeWrite:invalidateSetupBackup});
      if(result==='saved')report('Advertised location saved and read back.');
      if(result==='unchanged')report('The radio already matches the selected location.');
      return;
    }
    const read=async step=>nodeSetupReadback(step,await request(`get ${step.key}`));
    const changes=[];
    for(const step of steps){
      const before=await read(step);
      if(!nodeSetupMatches(step,before))changes.push({step,before});
    }
    if(!changes.length){report('The radio already matches the selected settings.');return;}
    if(!await review(changes))return;
    for(const {step,before} of changes){
      if(await read(step)!==before)fail(`${step.label} changed during review. Review the settings again.`);
    }
    invalidateSetupBackup();
    for(const {step} of changes){
      const command=`set ${step.key} ${step.value}`;
      log(step.key==='owner.info'?'> set owner.info [redacted]':`> ${command}`);
      const reply=commonCliReplyState(await request(command),command);
      if(reply.state!=='complete'||reply.text!=='OK'||!nodeSetupMatches(step,await read(step)))fail(`${step.label} could not be verified. Earlier settings may already have changed.`);
    }
    report(action==='cascadia'?'Cascadia repeater settings saved and read back.':'Settings saved and read back.');
  });
}
function updateQuickSettingsControls(){
  const bootloader=$('already-bootloader').checked||dfuIds.has(portId(state.port))||currentManualNrfDfu()||currentAcknowledgedNrfDfu();
  const blocked=state.busy||!state.port||isNonMeshCore()||quickSettingsBlocked()||bootloader;
  const lastDevice=state.portLabelEvidence?.port===state.port?state.portLabelEvidence.device:null;
  const bluetoothDevice=!state.port&&state.bluetooth?.link.connected?state.bluetooth.device:null;
  const architecture=state.device?.architecture||lastDevice?.architecture||bluetoothDevice?.architecture||
    (bluetoothDevice&&bluetoothNrfCompanion(bluetoothDevice)?'nrf52':catalogArchitecture());
  const hideWifi=architecture==='nrf52';
  $('quick-wifi-controls').hidden=hideWifi;
  $('quick-wifi-network').hidden=hideWifi;
  const setupDevice=state.device||lastDevice,wadamesh=wadameshConfigTargetCurrent(state.wadameshConfigTarget);
  updateQuickClockControls(blocked,wadamesh);
  $('quick-node-location').hidden=wadamesh;
  $('quick-owner-settings').hidden=wadamesh||setupDevice?.role!=='common-cli';
  $('quick-cascadia-settings').hidden=wadamesh||setupDevice?.catalogRole!=='repeater';
  $('quick-node-location-save').disabled=blocked||wadamesh;
  $('quick-owner-save').disabled=blocked||$('quick-owner-settings').hidden;
  $('quick-cascadia-apply').disabled=blocked||$('quick-cascadia-settings').hidden;
  $('quick-radio-settings').hidden=wadamesh;
  $('quick-radio-preset').disabled=state.busy||!commonPresetsLoaded;
  $('quick-radio-apply').disabled=blocked||wadamesh||!selectedCommonPreset();
  for(const id of [...quickSettingButtons,...quickSettingFields])$(id).disabled=blocked;
  // start ota means BLE DFU on nRF52. Only a fresh application identity can
  // expose the ESP32 Wi-Fi hotspot shortcut, never the hardware picker alone.
  $('quick-wifi-ota-ap').disabled ||= state.device?.architecture!=='esp32';
  const message=state.quickSettingsMessage;
  $('quick-settings-status').textContent=state.busy?'Working… Keep USB connected.':quickSettingsBlocked()?'Finish the current flash or USB handoff before changing settings.':!state.port?'Connect the radio’s application USB port to change settings.':isNonMeshCore()?'These settings require a running MeshCore application.':bootloader?'Settings are unavailable on this DFU port. Choose the application USB port.':message?.port===state.port&&message.generation===state.generation?message.text:'Buttons send settings over USB. Unsupported features are reported by the firmware.';
}
$('quick-node-map-toggle').onclick=toggleNodeLocationMap;
$('quick-clock-sync').onclick=()=>operation(()=>runQuickClock(quickClockResult()?.status==='ahead'),{scrollNextStep:false});
$('quick-node-map-center').onclick=()=>nodeLocationMap?.useCenter();
for(const [control,action] of [['quick-node-location-save','location'],['quick-owner-save','owner'],['quick-cascadia-apply','cascadia']])$(control).onclick=()=>operation(()=>saveQuickNodeSetup(action));
$('quick-radio-preset').onchange=()=>{commonPresetChosen=true;updateQuickSettingsControls();};
$('quick-radio-apply').onclick=()=>operation(applyCommonRadioPreset);
async function runQuickSetting(action){
  requireMeshCoreApplication();
  if(!state.port)fail('Choose a MeshCore application USB port first.');
  if(quickSettingsBlocked())fail('Finish the current flash, verification or USB handoff before changing settings.');
  if(dfuIds.has(portId(state.port))||$('already-bootloader').checked||currentManualNrfDfu()||currentAcknowledgedNrfDfu())fail('Settings cannot run on this DFU port. Choose the application USB port.');
  const port=state.port,generation=state.generation,publicKey=state.device?.publicKey;
  const values={name:$('quick-name').value,password:action==='password'?$('quick-admin-password').value:$('quick-wifi-password').value,ssid:$('quick-wifi-ssid').value};
  // Validate before opening USB. The planner never includes supplied values in
  // labels/errors. Firmware may echo secret setters, including in errors.
  let plan,settingLabel;
  const assertCurrent=()=>{if(state.port!==port||state.generation!==generation)fail('The selected radio changed or disconnected. No further settings were sent.');};
  let completed=0,evidenceInvalidated=false,hotspotUrl=null;
  try{
    plan=quickSettingPlan(action,{...values,role:state.device?.role});
    if(action==='wifi-ota-ap'&&state.device?.architecture!=='esp32')fail('The Wi-Fi hotspot shortcut requires an identified ESP32 application.');
    invalidateApplicationEvidence();evidenceInvalidated=true;
    await linkOperation(async link=>{
      assertCurrent();
      const device=await readApplication(link);assertCurrent();requireMeshCoreApplication();
      if(!['common-cli','companion'].includes(device?.role))fail('The radio did not answer as a MeshCore application.');
      if(publicKey&&device.publicKey&&publicKey.toLowerCase()!==device.publicKey.toLowerCase())fail('The radio identity changed. Detect it again before changing settings.');
      if(device.role==='companion'&&!(device.protocol>=14))fail('These settings require Companion protocol 14 or newer. Use current Keymind firmware.');
      if(action==='wifi-ota-ap'&&device.architecture!=='esp32')fail('The Wi-Fi hotspot shortcut requires an identified ESP32 application.');
      plan=quickSettingPlan(action,{...values,role:device.role});
      const companion=device.role==='companion'?new MeshCore(link):null;
      for(const command of plan.commands){
        settingLabel=action==='wifi-save'?(command.startsWith('set wifi.pwd')?'Wi-Fi password':'Wi-Fi network name'):plan.label;
        assertCurrent();
        if(plan.secret){
          const commandName=command.match(/^(?:password|set wifi\.(?:pwd|ssid))(?= |$)/)?.[0]||'Command';
          log(`> ${commandName} [redacted]`);
        }else log(`> ${command}`);
        const reply=await (companion?companion.cli(command):link.command(command));assertCurrent();
        const result=commonCliReplyState(reply,command);
        if(result.state!=='complete')fail(result.state==='unsupported'?`“${settingLabel}” is not supported by the running firmware.`:`The firmware did not confirm “${settingLabel}”.`);
        if(action==='wifi-ota-ap')hotspotUrl=quickHotspotUrl(result.text);
        const acknowledged=action==='wifi-status'||(action==='password'?/^password now:\s*/i.test(result.text):action==='wifi-ota-ap'?!!hotspotUrl:/^OK\b/i.test(result.text));
        if(!acknowledged)fail(`No setting acknowledgment was received for “${settingLabel}”. Check the USB connection and try again.`);
        completed++;
        // Do not log raw replies to setters. Even non-secret setters can
        // include a secret in an unexpected reply from the application.
        log(action==='wifi-status'?`Wi-Fi status: ${result.text}`:`${plan.label}: command accepted.`);
      }
    });
    assertCurrent();
    const message=action==='wifi-status'?'Wi-Fi status is shown in the console.':action==='wifi-ota-ap'?`Wi-Fi update hotspot started. Join MeshCore-OTA, open ${hotspotUrl} and sign in as admin with the node’s admin password. Keep USB connected.`:`${plan.label}: command accepted. ${plan.warning||'Saved by the firmware; restart if required.'}`;
    state.quickSettingsMessage={port,generation,text:message};notice(message);
  }catch(error){
    const earlier=completed?' Earlier values may already have changed.':'';
    const message=plan?.secret?`“${settingLabel||plan.label}” could not be completed. Check firmware support and the USB connection. Earlier values may already have changed.`:`${error.message||'Settings could not be completed.'}${earlier}`;
    state.quickSettingsMessage={port,generation,text:message};throw new Error(message);
  }finally{
    $('quick-admin-password').value='';$('quick-wifi-password').value='';
    for(const [fieldId] of quickPasswordControls)setQuickPasswordVisibility(fieldId,false);
    // Any setting can change future backup/flash evidence. Preserve a freshly
    // discovered non-MeshCore identity so later controls still refuse commands.
    if(evidenceInvalidated&&!isNonMeshCore())invalidateApplicationEvidence();
  }
}
for(const [id,action] of Object.entries({'quick-logging-on':'logging-on','quick-logging-off':'logging-off','quick-wifi-status':'wifi-status','quick-wifi-on':'wifi-on','quick-wifi-off':'wifi-off','quick-wifi-ota-ap':'wifi-ota-ap','quick-name-save':'name','quick-password-save':'password','quick-wifi-save':'wifi-save'}))$(id).onclick=()=>operation(()=>runQuickSetting(action));
function importCurrent(s){
  return s&&state.restore===s.archive&&state.port===s.port&&state.generation===s.generation&&
    s.session===appConfigBluetoothTarget()&&s.newHardware===$('new-hardware').checked&&
    s.replaceIdentity===$('replace-identity').checked&&!restoreWorkflowBlocked()&&
    (!!s.session||!$('already-bootloader').checked);
}
function clearImportSelection(){
  state.importSelection=null;
  $('import-rows').replaceChildren();
  $('restore-report').hidden=false;
}
function syncImportSelection(){
  const role=state.restore?.payload?.role;
  if(state.importSelection&&!importCurrent(state.importSelection))clearImportSelection();
  const selection=state.importSelection;
  const supported=['common-cli','app-config','companion'].includes(role);
  const bluetooth=role!=='common-cli'&&appConfigBluetoothTarget();
  $('selective-import').hidden=!supported||!!selection;
  $('selective-import').disabled=state.busy||restoreWorkflowBlocked()||(!bluetooth&&$('restore').disabled);
  $('import-selection').hidden=!selection;
  $('restore').hidden=!!selection;
  if(selection){
    $('retry-restore').hidden=true;
    const n=selection.rows.filter(row=>row.input.checked).length;
    $('import-selected').textContent='Review selected ('+n+')';
    $('import-selected').disabled=state.busy||!n;
    if(selection.contactSummary)selection.contactSummary.textContent='Contacts · '+selection.contacts.filter(row=>row.input.checked).length+' of '+selection.contacts.length+' selected';
  }
}
function renderImportSelection(context,comparison){
  const container=$('import-rows');
  container.replaceChildren();
  const rows=comparison.rows.slice().sort((a,b)=>Number(a.same)-Number(b.same));
  const contacts=rows.filter(row=>row.id.startsWith('contact-'));
  const group=document.createElement('details'),contactSummary=document.createElement('summary');
  group.append(contactSummary);
  for(const row of rows){
    const label=document.createElement('label'),input=document.createElement('input'),title=document.createElement('span'),detail=document.createElement('small');
    input.type='checkbox';input.checked=!row.same;input.value=row.id;input.onchange=syncImportSelection;
    title.textContent=row.label;
    detail.textContent=row.same?'Matches':row.detail||'Different';
    label.append(input,title,detail);
    (row.id.startsWith('contact-')?group:container).append(label);
    row.input=input;
  }
  const unavailable=comparison.unavailable;
  if(contacts.length)container.append(group);
  if(unavailable.length){
    const details=document.createElement('details'),summary=document.createElement('summary'),reasons=document.createElement('pre');
    summary.textContent='Unavailable ('+unavailable.length+')';reasons.className='restore-report';
    reasons.textContent=unavailable.map(row=>row.label+' — '+row.reason).join('\n');
    details.append(summary,reasons);container.append(details);
  }
  state.importSelection={...context,rows,targetKey:comparison.targetKey,contacts,contactSummary};
  const changed=rows.filter(row=>!row.same).length;
  $('restore-summary').textContent=changed+' different · '+(rows.length-changed)+' matching · '+unavailable.length+' unavailable. Nothing written.';
  $('restore-report').hidden=true;
  $('import-selection').hidden=false;
}
async function compareImportedSettings(){
  const archive=state.restore,p=verifyBackup(archive),session=appConfigBluetoothTarget();
  if(!session)requireMeshCoreApplication();
  const context={archive,port:state.port,generation:state.generation,session,newHardware:$('new-hardware').checked,replaceIdentity:$('replace-identity').checked};
  const assertCurrent=()=>{if(!importCurrent(context))fail('Radio or backup changed. Compare again.');};
  assertCurrent();
  const report=(_value,message)=>{$('restore-summary').textContent=message;};
  const compare=async link=>{
    assertCurrent();
    if(p.role==='common-cli'){
      if(session)fail('Connect the running repeater over USB.');
      return restoreCommonCli(link,p,{newHardware:context.newHardware,compareOnly:true,assertCurrent},report);
    }
    return new MeshCore(link).compareRestore(archive,report);
  };
  report(0,'Comparing settings…');
  let comparison;
  try{comparison=await (session?compare(session.link):linkOperation(compare));}
  catch(error){$('restore-summary').textContent='Comparison stopped. Nothing was written.';throw error;}
  assertCurrent();
  if(session&&comparison.targetKey!==session.device.publicKey)fail('The Bluetooth radio changed. Reconnect and compare again.');
  renderImportSelection(context,comparison);
}
$('selective-import').onclick=()=>operation(compareImportedSettings,{scrollNextStep:false});
$('wireless-selective-import').onclick=()=>operation(async()=>{
  const context=wirelessRestoreContext();
  if(!context||state.port||appConfigBluetoothTarget()!==context.session)fail('Reconnect the Bluetooth Companion to compare settings.');
  state.restore=context.archive;
  $('new-hardware').checked=false;$('replace-identity').checked=false;
  showRestorePreview();revealPanel('backups');
  $('restore-preview').scrollIntoView({block:'start'});
  await compareImportedSettings();
},{scrollNextStep:false});
for(const id of ['import-changes','import-clear'])$(id).onclick=()=>{
  if(state.busy||!state.importSelection)return;
  for(const row of state.importSelection.rows)row.input.checked=id==='import-changes'&&!row.same;
  syncImportSelection();
};
$('import-cancel').onclick=()=>{if(!state.busy){showRestorePreview();controls();}};
$('import-selected').onclick=()=>{
  const selection=state.importSelection;
  if(state.busy||!importCurrent(selection))return;
  const selected=selection.rows.filter(row=>row.input.checked);
  if(!selected.length)return;
  const labels=selected.filter(row=>!row.id.startsWith('contact-')).map(row=>row.label);
  if(selected.length>labels.length)labels.push('Contacts to merge · '+(selected.length-labels.length));
  return operation(()=>restoreSelectedBackup(null,null,{...selection,fields:selected.map(row=>row.id),labels}),{scrollNextStep:false});
};
function canRetryRestore(){
  const retry=state.restoreRetry;
  return !!retry&&retry.archive===state.restore&&retry.port===state.port&&retry.generation===state.generation&&
    retry.newHardware===$('new-hardware').checked&&retry.replaceIdentity===$('replace-identity').checked;
}
function showRestorePreview(){
  clearImportSelection();$('restore-report').hidden=false;
  state.restoreRetry=null;
  state.restorePreview=null;$('restore-preview').hidden=!state.restore;$('restore-summary').textContent='';$('restore-report').textContent='';
  if(!state.restore)return;
  const p=verifyBackup(state.restore);
  if(p.role==='common-cli'){
    const preview=commonCliRestorePreview(p,{newHardware:$('new-hardware').checked,replaceIdentity:$('replace-identity').checked});state.restorePreview=preview;
    $('restore-summary').textContent=`${preview.operations.length} supported serial settings ready for review. No commands have been sent.`;
    $('restore-report').textContent=[...preview.operations.map(item=>'Ready: '+item.label),...(preview.skipped||[]).map(item=>`Skipped: ${item.label||item.id} — ${item.reason}`),...(preview.warnings||[])].join('\n');
  }else if(p.role==='companion'){
    state.restorePreview={role:'companion'};$('restore-summary').textContent=`Companion backup: ${p.channels.length} channels and ${p.contacts.length} contacts. No settings have been written.`;
    $('restore-report').textContent='Identity, channels, contacts and supported settings will be checked against the selected companion before writing. Firmware versions are diagnostic only.';
    if(p.wadamesh)$('restore-report').textContent+=' Repeat, path hash, BLE PIN, telemetry, auto-add, tuning, scope and custom variables are restored when captured and supported. UI and Wi-Fi files are restored separately using Download saved files and offline copyback to the same device/storage layout.';
  }else if(p.role==='ripple'){
    state.restorePreview={role:'ripple',privateIdentity:true};
    $('restore-summary').textContent=`Verified Ripple identity ${p.publicKey.slice(0,12)}. Restore moves only this identity to a MeshCore companion or Wadamesh.`;
    $('restore-report').textContent=p.files.length?`${p.files.length} original SD files are preserved. Use Download SD files to restore them to Ripple. Contacts, channels and preferences are not converted to companion settings.`:'Saved contacts, channels and preferences were not captured. Add the Ripple SD folder to preserve its original files.';
  }else if(p.role==='app-config'){
    const {config}=p,channels=config.channels||[],contacts=config.contacts||[];
    const operations=[
      ...(channels.length?[`${channels.length} channels`]:[]),
      ...(contacts.length?[`${contacts.length} contacts`]:[]),
      ...(config.name!==undefined?['Node name']:[]),
      ...(config.radio_settings?['Radio settings']:[]),
      ...(config.position_settings?['Advertised position']:[]),
      ...(Object.keys(config.other_settings||{}).length?['Other supported node settings']:[]),
    ];
    state.restorePreview={role:p.role,operations,privateIdentity:!!config.private_key};
    $('restore-summary').textContent='MeshCore app config ready for review.';
    $('restore-report').textContent=[
      ...operations.map(label=>'Ready: '+label),...channels.map(channel=>'Channel: '+channel.name),
      'Channels and contacts are merged into the selected Companion.',
      config.private_key?'The config includes a private key. Select identity replacement only if you want to use it.':'The radio keeps its current identity.',
      'The Companion API applies channel names and keys. Per-channel region scope, retention and app-only preferences stay in the app JSON.',
    ].join('\n');
  }else fail('This backup role is not supported for restore.');
}
$('import-backup-json').onclick=()=>{if(!state.busy){$('backup-file').value='';$('backup-file').click();}};
for(const id of ['new-hardware','replace-identity'])$(id).onchange=()=>{if(state.busy)return;try{showRestorePreview();}catch(error){notice(error.message||String(error),true);}controls();};
$('backup-file').onchange = () => operation(async () => {
  revealPanel('backups');
  clearImportSelection();
  state.restoreRetry=null;
  state.restore=null;state.restorePreview=null;$('restore-preview').hidden=true;$('restore-summary').textContent='';$('restore-report').textContent='';$('new-hardware').checked=false;$('replace-identity').checked=false;
  const file=$('backup-file').files[0];if(!file)return;if(file.size>(8<<20))fail('Backup exceeds 8 MiB.');
  let raw;try{raw=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());}
  catch{fail('Choose a valid UTF-8 JSON backup.');}
  notice('Validating backup integrity locally…');
  const archive=await parseBackup(raw,{validatePython:args=>(state.planner ||=new BrowserPlanner()).call('validateBackup',args)}),p=verifyBackup(archive);state.restore=archive;
  if(p.role==='ripple'){state.backupApproved=null;state.rippleBackup={archive,json:raw,summary:backupSummary(archive),coverage:backupCoverage(archive),filename:file.name,port:null};$('ripple-summary').textContent=`Imported verified Ripple identity ${p.publicKey.slice(0,12)}. ${p.files.length} original SD files.`;}
  if(p.role==='companion'&&p.wadamesh)rememberWadameshBackup({archive,json:raw,summary:backupSummary(archive),coverage:backupCoverage(archive),filename:file.name,port:null});
  try{showRestorePreview();}catch(error){state.restore=null;state.restorePreview=null;$('restore-preview').hidden=true;throw error;}
  if(p.role==='app-config'){
    $('backup-summary').textContent='MeshCore app JSON loaded. Review it and connect your Companion over USB or Bluetooth.';
    return;
  }
  $('backup-summary').textContent=p.role==='ripple'?'Verified Ripple backup. Download its private key or original SD files, or review identity restore. Nothing uploaded or written.':p.role==='companion'?`Verified local archive: ${p.publicKey.slice(0,12)} - ${p.channels.length} channels - ${p.contacts.length} contacts. Nothing uploaded or restored.`:'Verified CommonCLI JSON. Review supported settings, then restore through the serial console. Nothing uploaded or written.';
});
function appConfigBluetoothTarget(){
  const session=state.bluetooth;
  return !state.port&&session?.link.connected&&session.device.role==='companion'&&!isMeshtastic(session.device)?session:null;
}
async function restoreAppConfigBackup(archive,selection=null){
  const session=appConfigBluetoothTarget(),port=state.port,replaceIdentity=$('replace-identity').checked;
  const preview=state.restorePreview;
  if(!preview||(!preview.operations.length&&!replaceIdentity))fail('This JSON has no supported settings selected for restore.');
  if(!session)requireMeshCoreApplication();
  let generation=state.generation;
  const assertCurrent=()=>{
    if(state.restore!==archive||state.port!==port||state.generation!==generation||
      $('replace-identity').checked!==replaceIdentity||restoreWorkflowBlocked()||
      (session?appConfigBluetoothTarget()!==session:$('already-bootloader').checked))
      fail('The selected backup or radio changed. Restore stopped.');
  };
  const restore=async link=>{
    assertCurrent();
    const radio=new MeshCore(link),self=await radio.self(),target=bytesToHex(self.subarray(4,36));
    if(self[1]!==1||(session&&target!==session.device.publicKey))fail('Connect the intended MeshCore Companion.');
    if(selection&&selection.targetKey!==target)fail('The radio changed. Compare the backup again.');
    const detail=[`Target radio: ${target.slice(0,12)}`,...(selection?.labels||preview.operations),
      replaceIdentity?'Replace the target identity':'Keep the target identity'].join('\n');
    if(!await confirm('Restore MeshCore app config?',detail,
      'Restore merges channels and contacts and writes the listed settings in order. Keep the radio connected until readback finishes.',
      'RESTORE APP CONFIG',{detailLines:true,primaryAction:true}))return;
    assertCurrent();
    if(state.verification)clearVerification();
    clearImportSelection();
    invalidateApplicationEvidence();invalidateFirmwareSelection();generation=state.generation;
    const guarded={};
    for(const method of ['read','write','readFrame','writeFrame'])if(typeof link[method]==='function'){
      guarded[method]=async(...args)=>{
        assertCurrent();
        const value=await link[method](...args);
        assertCurrent();
        return value;
      };
    }
    if(session){session.backup=null;session.pendingBackup=null;session.reviewedUpdate=null;}
    let result;
    try{result=await new MeshCore(guarded).restoreAppConfig(archive,{replaceIdentity,expectedTargetPublicKey:target,fields:selection?.fields},progress);}
    catch(error){$('restore-summary').textContent='Restore stopped. Check the operation status before retrying.';throw error;}
    if(session){
      const channels=archive.payload.config.channels?.filter((_,i)=>!selection||selection.fields.includes('channel-'+i));
      if(channels?.length){
        const preferences=new Map((session.appConfigChannels||[]).map(channel=>[channel.secret,channel]));
        for(const channel of channels)preferences.set(channel.secret,channel);
        session.appConfigChannels=[...preferences.values()];
      }
      if(result.identityChanged)session.device.publicKey=result.publicKey;
    }
    $('restore-summary').textContent=`Restored and checked. Channels changed: ${result.channels}. Contacts changed: ${result.contacts}.`;
    if(selection)$('restore-report').textContent=selection.labels.join('\n');
    notice('Supported app settings restored and checked.');
  };
  if(session)return restore(session.link);
  return linkOperation(restore);
}
async function restoreSelectedBackup(bootloaderBackup=null,retry=null,selection=null){
  if(restoreWorkflowBlocked())fail('Finish the pending write, reset, migration or recovery before restoring settings.');
  if(selection&&!importCurrent(selection))fail('Radio or backup changed. Compare again.');
  if(state.restore?.payload?.role==='app-config')return restoreAppConfigBackup(state.restore,selection);
  const session=selection?.session;
  if(!session)requireMeshCoreApplication();
  if(!session&&(!state.port||dfuIds.has(portId(state.port))||$('already-bootloader').checked))fail('Select the radio’s application USB port before restoring settings; restore cannot run in ROM/DFU.');
  const archive=state.restore,generation=state.generation,port=state.port,pkg=state.pkg,plan=state.plan,installMode=state.installMode,p=verifyBackup(archive),options={newHardware:$('new-hardware').checked,replaceIdentity:$('replace-identity').checked};
  if(bootloaderBackup&&(bootloaderBackup!==state.bootloaderBackup||archive!==bootloaderBackup.archive||!canRestoreBootloaderBackup(bootloaderBackup)))
    fail('Reconnect the same verified Companion to restore its saved settings.');
  const expectedTargetPublicKey=bootloaderBackup?state.device.publicKey:null;
  const keepTargetIdentity=!!expectedTargetPublicKey&&expectedTargetPublicKey!==p.publicKey&&!p.privateKey;
  const common=p.role==='common-cli',ripple=p.role==='ripple',preview=common?commonCliRestorePreview(p,options):null;
  if(selection){
    options.fields=selection.fields;
    options.expectedTargetPublicKey=selection.targetKey;
    if(session&&!options.replaceIdentity)options.keepTargetIdentity=true;
  }
  if(retry&&(!common||retry!==state.restoreRetry||!canRetryRestore()))fail('Review the backup again before retrying.');
  if(!common&&!ripple&&p.role!=='companion')fail('This backup role is not supported for restore.');
  if(common&&!preview.operations.length&&!(options.replaceIdentity&&preview.privateIdentity))fail('This JSON has no supported settings selected for restore. Review the skipped-settings report.');
  const current=()=>state.restore===archive&&state.port===port&&state.generation===generation&&state.pkg===pkg&&state.plan===plan&&state.installMode===installMode&&$('new-hardware').checked===options.newHardware&&$('replace-identity').checked===options.replaceIdentity&&!restoreWorkflowBlocked()&&(session?appConfigBluetoothTarget()===session:!$('already-bootloader').checked);
  const detail=selection?[...selection.labels,options.replaceIdentity?'Replace the target identity':'Keep the target identity'].join('\n'):
    `Backup identity ${p.publicKey}. Different hardware: ${options.newHardware?'YES':'NO'}. Replace identity: ${options.replaceIdentity?'YES':'NO'}.`+(common?` Checking ${preview.operations.length} ${preview.operations.length===1?'setting':'settings'}. If one fails, restore continues with independent settings.`:'');
  const warning=[...(bootloaderBackup?['Confirm this is the same physical radio you backed up before the bootloader update.']:[]),
    ...(keepTargetIdentity?['The backup has no private key. The radio will keep its new identity.']:[]),
    'This writes only supported configuration values. It is not atomic. Firmware versions, partition layout, messages and logs are never restored. The previous startup reminder and prepared flash approval will be cleared. Keep power connected.',...(preview?.warnings||[])].join('\n');
  if(!retry&&!await confirm(selection?'Import selected settings?':ripple?'Restore Ripple identity to MeshCore or Wadamesh?':common?'Restore settings through the serial console?':'Restore companion settings?',detail,warning,`RESTORE ${p.publicKey.slice(0,8)}`,{detailLines:!!selection}))return;
  if(!current()||(bootloaderBackup&&(state.bootloaderBackup!==bootloaderBackup||state.device?.publicKey!==expectedTargetPublicKey||!canRestoreBootloaderBackup(bootloaderBackup))))fail('Selected device, backup or restore options changed during confirmation. Nothing was written.');
  if(selection&&!importCurrent(selection))fail('Radio or backup changed. Compare again.');
  clearImportSelection();
  verifyBackup(archive);if(state.verification)clearVerification();invalidateApplicationEvidence();invalidateFirmwareSelection();const approvedGeneration=state.generation;
  state.restoreRetry=null;
  if(retry){
    options.retryOf=retry.result;
    notice('Retrying failed settings…');
    log('Restore: Retrying failed settings only.');
  }
  let writeAttempted=false;
  const assertCurrent=()=>{if(state.restore!==archive||state.port!==port||state.generation!==approvedGeneration||$('new-hardware').checked!==options.newHardware||$('replace-identity').checked!==options.replaceIdentity||restoreWorkflowBlocked()||(session?appConfigBluetoothTarget()!==session:$('already-bootloader').checked))fail('Restore stopped. Selected device, backup or restore options changed.');};
  const problems=[];
  const failureText=item=>`Failed — ${item.label}. ${item.reason}`;
  const report=(value,message,failure)=>{
    progress(value,message);
    $('restore-summary').textContent=`${Number.isFinite(value)?Math.round(Math.max(0,Math.min(1,value))*100):0}% · ${message}`;
    log('Restore: '+message);
    if(common&&failure){
      problems.push(failureText(failure));
      $('restore-report').textContent=problems.join('\n');
      $('restore-report').scrollTop=0;
    }
  };
  const apply=async link=>{
    assertCurrent();const guarded={};for(const method of (session?['readFrame','writeFrame']:['command','read','write']))guarded[method]=async(...args)=>{assertCurrent();const value=await link[method](...args);assertCurrent();return value;};
    if(session){session.backup=null;session.pendingBackup=null;session.reviewedUpdate=null;}
    return ripple?restoreRippleIdentity(new MeshCore(guarded),p,{...options,assertCurrent}):common?restoreCommonCli(guarded,p,{...options,assertCurrent,beforeWrite:()=>{writeAttempted=true;}},report):new MeshCore(guarded).restore(archive,{...options,...(expectedTargetPublicKey?{expectedTargetPublicKey,keepTargetIdentity}:{})},report);
  };
  let result;try{result=await (session?apply(session.link):linkOperation(apply));}catch(error){
    if(common){
      // CommonCLI substitutes reviewed field names for raw replies and commands.
      const reason=error.message||'Restore stopped.';
      const next=writeAttempted?'Keep the backup. Check the radio before retrying. No erase is needed.':/no (?:region )?settings were written|nothing was (?:written|restored)/i.test(reason)?'':'No settings were written.';
      $('restore-summary').textContent=[reason,next].filter(Boolean).join(' ');
    }else $('restore-summary').textContent='Restore stopped. Earlier settings may already have changed; see the operation log before retrying.';
    throw error;
  }
  assertCurrent();
  if(result?.warnings?.length)log(result.warnings.join('\n'));
  if(ripple){$('restore-summary').textContent=result.identityChanged?'Ripple identity restored and verified.':'The companion already has this verified identity.';$('restore-report').textContent='Only the identity was imported. Original Ripple SD files remain available through Download SD files.';notice('Ripple identity verified on the companion.');return;}
  if(common){
    const restored=result?.restored||[],failed=result?.failed||[],skipped=result?.skipped||[];
    const unchanged=restored.filter(item=>item.unchanged).length;
    const counts=`${restored.length-unchanged} restored · ${unchanged} unchanged · ${failed.length} failed · ${skipped.length} skipped.`;
    $('restore-report').textContent=[...failed.map(failureText),...restored.map(item=>(item.unchanged?'Unchanged: ':'Restored: ')+item.label),...skipped.map(item=>`Skipped: ${item.label||item.id} — ${item.reason}`),...(result?.warnings||[])].join('\n');
    $('restore-report').scrollTop=0;
    $('restore-summary').textContent=counts;
    if(failed.length){
      state.restoreRetry={archive,port,generation:approvedGeneration,newHardware:options.newHardware,replaceIdentity:options.replaceIdentity,result};
      const restart=result.identityPendingReboot?'Reboot manually and verify the saved identity.':result.restartRequired?'Some settings require a manual restart.':'';
      const guidance=[counts,'Keep your backup. No erase is needed.',restart].filter(Boolean).join(' ');
      $('restore-summary').textContent=guidance;
      notice(guidance+' '+failureText(failed[0]),true);
      return;
    }
    notice(result?.identityPendingReboot?'Supported settings restored. The replacement identity is saved but requires a manual reboot; its running identity has not yet been verified.':!restored.length?'No settings were changed. Review the skipped-settings report.':result?.restartRequired?'Supported settings saved and checked. A manual restart is required to apply some changes; see the restore report.':`Supported serial settings restored and checked. ${skipped.length} skipped; see the restore report${result?.warnings?.length?' for limitations and any manual restart requirements':''}.`);
  }else {
    if(session&&options.replaceIdentity)session.device.publicKey=p.publicKey;
    if(selection){
      $('restore-summary').textContent=result.warnings?.length?'Import finished. Review the warnings below.':'Selected settings restored and checked.';
      $('restore-report').textContent=[...(result.warnings||[]),...selection.labels].join('\n');
      notice($('restore-summary').textContent);
      return;
    }
    if(p.wadamesh){$('restore-summary').textContent='Supported Wadamesh mesh settings restored and read back.';$('restore-report').textContent=(result?.warnings||[]).join('\n')+'\nUI and Wi-Fi preferences require Download saved files and offline copyback to the same device/storage layout. These files were not written over USB.';}
    if(bootloaderBackup&&state.bootloaderBackup===bootloaderBackup&&!saveBootloaderBackup(null))
      log('Settings were restored. The browser could not remove the retained backup from tab storage.');
    notice('Supported companion settings restored and read back. '+(result?.warnings?.length?result.warnings.join(' ')+' ':'')+(p.wadamesh?'Restore saved UI and Wi-Fi files separately while the device is off.':'Review optional CLI snapshots separately.'));
  }
}
$('retry-restore').onclick=()=>{
  if(state.busy||$('retry-restore').disabled||!canRetryRestore())return;
  const retry=state.restoreRetry;
  return operation(()=>restoreSelectedBackup(null,retry),{scrollNextStep:false});
};
$('restore').onclick = () => {
  if(state.busy)return;
  if(restoreWorkflowBlocked()){notice('Finish the pending write, reset, migration or recovery before restoring settings.',true);return;}
  return operation(()=>restoreSelectedBackup());
};
$('restore-bootloader-backup').onclick=()=>{
  if(state.busy)return;
  const backup=state.bootloaderBackup;
  if(!canRestoreBootloaderBackup(backup)){notice('Reconnect the same verified Companion to restore its saved settings.',true);return;}
  return operation(async()=>{
    const payload=verifyBackup(backup.archive);
    state.restore=backup.archive;
    $('new-hardware').checked=false;
    $('replace-identity').checked=!!payload.privateKey&&payload.publicKey!==state.device.publicKey;
    showRestorePreview();
    await restoreSelectedBackup(backup);
  });
};
$('discard-bootloader-backup').onclick=()=>operation(()=>{
  const backup=state.bootloaderBackup;
  if(!backup)return;
  if(!saveBootloaderBackup(null))fail('The browser could not clear the saved backup from tab storage.');
  if(state.restore===backup.archive){state.restore=null;showRestorePreview();}
  if(state.backup?.archive===backup.archive){clearBackupJson();state.backup=null;}
  notice('Browser backup cleared.');
});
petTracking = petPanel({
  $, operation, linkOperation, confirmChange: message => window.confirm(message),
  target: () => ({port: state.port, generation: state.generation}),
  available: () => !!state.port && !state.busy && !restoreWorkflowBlocked()
    && !$('already-bootloader').checked && !dfuIds.has(portId(state.port)),
});
readerBooks = readerPanel({
  $, operation, linkOperation,
  getTarget: () => ({ port: state.port, generation: state.generation }),
  allowed: () => !!state.port && !restoreWorkflowBlocked() && !isNonMeshCore()
    && !$('already-bootloader').checked && !dfuIds.has(portId(state.port)),
  busy: () => state.busy,
  confirmRemove: book => confirm('Remove this Reader book?', book.title,
    'Only this book will be removed from the selected radio.', 'REMOVE BOOK'),
});
$('send-command').onclick = async () => {
  await operation(async () => {
    requireMeshCoreApplication();const command=$('command').value.trim();
    if(!command||/[\r\n\x00]/.test(command))fail('Enter one command.');
    invalidateApplicationEvidence();
    try{await linkOperation(async link=>{const role=$('backup-role').value==='auto'?(await readApplication(link)).role:$('backup-role').value;requireMeshCoreApplication();log(role==='common-cli'?await link.command(command):await new MeshCore(link).cli(command));});}
    finally{invalidateApplicationEvidence();}
  },{scrollNextStep:false});
  if(!state.busy&&!state.nextDialogAction)$('command').focus?.({preventScroll:true});
};
$('clear-log').onclick = () => { $('log').textContent = 'Log cleared locally.';syncFlashConsole({follow:true}); };
$('flash-progress-dialog').addEventListener('cancel',event=>{if(state.flashProgress)event.preventDefault();});
$('flash-progress-dialog').addEventListener('keydown',event=>{if(state.flashProgress&&event.key==='Escape'){event.preventDefault();event.stopPropagation();}});
$('flash-progress-close').onclick=closeFlashResult;
$('flash-progress-reconnect').onclick=()=>{
  const reconnect=activationReconnect(),flashResult=state.flashResult;
  if(reconnect)return chooseActivationApplicationPort(reconnect);
  if((flashResult?.bootloader||flashResult?.wireless)&&canVerifyWireless()){
    closeFlashResult();
    return operation(verifyWirelessUpdate,{resumeWorkflow:false});
  }
  if(flashResult?.reconnect&&state.verification)return operation(()=>selectUsbPort({flashResult}),{reportStage:'Startup verification'});
};
$('flash-progress-dialog').addEventListener('close',()=>{if(!state.flashProgress){state.flashResult=null;updatePostFlashAdvice();updateNextAction();}});
window.addEventListener('beforeunload',event => { if (state.busy||state.flashProgress||state.migrationApproval) { event.preventDefault(); event.returnValue = ''; } });
window.addEventListener('hashchange',openLinkedPanel);openLinkedPanel();
window.addEventListener('click',event=>{
  // A same-fragment link does not emit hashchange; reopen a tool even if the
  // user collapsed it after the previous visit.
  const link=event.target?.closest?.('a[href^="#"]'),id=link?.getAttribute('href')?.slice(1);
  if(id==='display-font'&&window.location?.hash==='#display-font')openLinkedPanel();
  if(['firmware-choices','backups','console','capabilities','advanced-options','reader-books','pet-tracking','check-uf2'].includes(id))revealPanel(id);
});
if(state.migration) notice('A partition migration is pending in this browser. Keep power connected, select its original firmware and the same device. Application commands are blocked until final verification.');
if(state.recovery)notice('nRF52 recovery is pending. Choose the same radio’s DFU port and the matching application. No further erase is needed.');
if(state.espRecovery)notice('An interrupted ESP32 write is pending. Select its original exact image and the same radio’s waiting ROM port without resetting it.');
$('iphone-bluetooth-help').hidden=!appleMobile;
if(appleMobile||androidMobile){
  $('wifi-companion-os').textContent=appleMobile?'On iPhone or iPad, open Settings > Wi-Fi':'On Android, open Settings > Network & internet > Internet (on Samsung, Settings > Connections > Wi-Fi)';
  const guide=$('wifi-companion-os-help');
  guide.href=appleMobile?'https://support.apple.com/en-us/111107':'https://support.google.com/android/answer/9075847';
  guide.hidden=false;
}
const usbDriverOsSelect=$('usb-driver-os');
usbDriverOsSelect.value=usbDriverOs||'windows';
usbDriverOsSelect.onchange=()=>{
  for(const content of document.querySelectorAll('#usb-driver-help [data-driver-os]')){
    content.hidden=!content.getAttribute('data-driver-os').split(' ').includes(usbDriverOsSelect.value);
  }
};
usbDriverOsSelect.onchange();
if ('serial' in navigator) {
  $('browser-status').textContent = 'Web Serial available';
  navigator.serial.addEventListener('connect',event=>{
    const port=event.port||event.target;
    if(state.nrfReturn?.port===port&&state.nrfReturn.disconnected){
      state.nrfReturn.returned=true;
      state.nrfReturn.onReturn?.();
      checkPendingDfuReturn();
    }
    observeEspReconnect(port,true);
    if(openingApplication?.port===port)openingApplication.disconnected=false;
    if(state.knownApplicationPort?.port===port){
      state.knownApplicationPort.available=true;
      if(state.backupApplicationRequest)state.backupApplicationRequest.reconnectPort=port;
      if(!requestAutomaticBackupReconnect())requestAutomaticVerification();
    }
    // Only the exact already user-granted object can resume itself. A changed
    // interface needs requestPort from a user click; never enumerate/guess a radio.
    if(state.migrationApproval&&port===state.approvalPort&&['waiting-rom','waiting-application'].includes(state.migrationApproval.phase)){
      if(state.busy)state.approvalResumeRequested={port,phase:state.migrationApproval.phase};
      else void operation(()=>resumeApprovedPort(port));
    }
  });
  navigator.serial.addEventListener('disconnect',event => {
    const disconnected=event.port||event.target;
    if(state.nrfReturn?.port===disconnected){
      state.nrfReturn.disconnected=true;
      state.nrfReturn.returned=false;
    }
    observeEspReconnect(disconnected,false);
    if(state.backupApplicationRequest?.quitPort===disconnected)state.backupApplicationRequest.quitDisconnected=true;
    if(state.espChipFilter?.port===disconnected&&!(state.chipInspection?.port===disconnected&&state.chipInspection.finishing))state.espChipFilter=null;
    if(state.knownApplicationPort?.port===disconnected)state.knownApplicationPort.available=false;
    if(disconnected!==state.port)return;
    // A brief disconnect during identification may clear during the open retry.
    // Only the same selected SerialPort can continue during that window.
    if(openingApplication?.port===disconnected&&openingApplication.generation===state.generation){
      openingApplication.disconnected=true;
      return;
    }
    disconnectSelectedPort();
  });
} else {
  const status=$('browser-status');
  status.textContent='Web Serial unavailable';status.href='https://github.com/mikecarper/meshfirmware';status.title='Get the Windows/Linux flasher';status.target='_blank';status.rel='noopener noreferrer';
  if(appleMobile||androidMobile){
    $('select-port').hidden=true;
    status.hidden=true;
  }
  if (navigator.bluetooth?.requestDevice) {
    notice('');
  } else if(appleMobile){
    const launch=$('open-bluefy');
    if(window.location.protocol==='https:'){
      const target=new URL(launch.href);
      target.searchParams.set('url',window.location.href);
      launch.href=target.href;
    }
    launch.hidden=false;
    $('get-bluefy').hidden=false;
    notice('After installing Bluefy, return here and tap Open in Bluefy.');
  } else if(androidMobile){
    $('open-chrome').hidden=false;
    $('copy-chrome').hidden=false;
    syncChromeLink(null);
    notice('This browser does not support Web Bluetooth. If Chrome doesn’t open, copy the link and paste it there.');
  } else {
    notice('Use a browser with Web Serial support (typically desktop Chrome or Edge), or ',true);
    const link=document.createElement('a');
    link.href='https://github.com/mikecarper/meshfirmware';link.textContent='download the Windows/Linux flasher';link.target='_blank';link.rel='noopener noreferrer';
    $('notice').append(link,'. For Bluetooth updates, use Chrome or Edge on Windows or Mac, or Bluefy on iPhone or iPad. Catalog browsing and local file inspection still work.');
  }
}
const preparedWirelessReady=restoreWirelessUpdate();
getCatalog().then(async catalog => {
  state.items=catalog.items.map(item=>{const hardware=canonicalHardware(item.hardware);return hardware===item.hardware?item:{...item,hardware};});state.bootloaderCatalog=catalog.bootloaderCatalog||null;state.recoveryCatalog=catalog.recoveryCatalog||null;updateRecoveryChoices();
  $('catalog-status').textContent=`${state.items.length.toLocaleString()} artifacts · snapshot ${new Date(catalog.generatedAt).toLocaleString()} · ${catalog.warnings.length} provider warnings${catalog.cached?' · cached':''}`;
  let saved={...state.manualSelections};
  if(!resetSavedSelectionsOnLoad)try{const value=JSON.parse(localStorage.getItem('meshfirmware.selections')||'{}');if(value&&typeof value==='object'&&!Array.isArray(value))saved=value;}catch{}
  // Older saved versions remain visible, but only a marked user choice is a
  // preference during automatic device selection. Others use the latest.
  saved.provider=catalogProvider(saved.provider)||'Keymind Cascade';
  // Local files do not carry over to a new page. Restore an explicit link or
  // pending update through its own flow, without reusing an empty file picker.
  if(saved.provider==='Custom'&&$('provider').value!=='Custom'&&!installModeLocked())saved={provider:'Keymind Cascade'};
  // Older storage did not distinguish automatic Keymind from a user choice.
  // Keep deliberate legacy alternatives, but let the former default follow
  // this board. New selections save that distinction explicitly.
  const savedProviderExplicit=saved.providerExplicit===true||(saved.providerExplicit===undefined&&saved.provider!=='Keymind Cascade');
  if(typeof saved.hardware==='string')saved.hardware=canonicalHardware(saved.hardware);
  // Catalogs before the version preference marker saved automatic choices as
  // well as manual ones. When a newer exact board/role Keymind build exists,
  // use it rather than treating the stale automatic selection as deliberate.
  if(!installModeLocked()&&saved.provider==='Keymind Cascade'&&saved.versionExplicit!==true&&saved.hardware&&saved.role){
    const newest=latestStableFirmwareVersion(state.items.filter(item=>item.provider===saved.provider&&item.hardware===saved.hardware&&item.role===saved.role).map(item=>item.version));
    if(isPreviewVersion(saved.version))saved.version=newest||'';
    else if(newest&&(!saved.version||compareVersions(newest,saved.version)<0))saved.version=newest;
  }
  const linked=installModeLocked()?{}:linkedCatalogSelections(),hasLinked=Object.keys(linked).length>0;
  if(linked.build&&!linked.provider){
    const builds=state.items.filter(item=>item.name===linked.build&&matchesCatalogInstallMode(item,linked.mode||state.installMode)&&['hardware','role','version'].every(id=>!linked[id]||item[id]===linked[id]));
    const providers=[...new Set(builds.map(item=>item.provider))];
    if(providers.length===1)linked.provider=providers[0];
  }
  const selections=hasLinked?{provider:'Keymind Cascade',...linked}:saved;
  if(!state.pkg&&!state.esp&&!installModeLocked()&&!continuingDeviceFlow()&&!linked.provider&&(hasLinked||!savedProviderExplicit)){
    const provider=defaultFirmwareProvider({items:state.items,device:state.device||{},hardware:selections.hardware,role:linked.role,version:linked.version||(!hasLinked&&saved.versionExplicit===true?saved.version:''),architecture:catalogArchitecture()});
    if(provider!==selections.provider)for(const id of ['role','version'])if(!Object.hasOwn(linked,id)&&!(id==='version'&&saved.versionExplicit===true&&!hasLinked))delete selections[id];
    selections.provider=provider;
  }
  // An unavailable explicit provider must remain unavailable, not turn into
  // permission to substitute a different firmware and installation mode.
  if(linked.provider||(!hasLinked&&savedProviderExplicit))state.manualSelections.provider=selections.provider;
  // A temporarily incompatible provider/display scope must not discard a
  // deliberate version before runtime hardware detection can restore it.
  if(typeof selections.version==='string'&&selections.version&&(linked.version||(!hasLinked&&saved.versionExplicit===true)))state.manualSelections.version=selections.version;
  if(linked.mode&&installModeSource===null){state.installMode=linked.mode;installModeSource={kind:'manual',port:state.port};syncInstallMode();}
  let filtersMatched=true;
  const suggestedBuild=linked.build?null:undefined;
  filterCatalog('project',{suggestedBuild});
  for(const id of ['provider','hardware','role','version']){
    if([...$(id).options].some(o=>o.value===selections[id])){
      $(id).value=selections[id];
      if((id==='provider'&&!hasLinked&&savedProviderExplicit)||Object.hasOwn(linked,id)||(id==='version'&&saved.versionExplicit===true&&!hasLinked))state.manualSelections[id]=selections[id];
      if(id==='provider'&&state.manualSelections.provider)applyWadameshInstallDefault({explicitMode:!!linked.mode});
      filterCatalog(id,{suggestedBuild});
    }else if(Object.hasOwn(linked,id))filtersMatched=false;
  }
  applyDefaultProvider();
  if(linked.build&&filtersMatched){
    const matches=[...$('artifact').options].filter(o=>o.value&&state.items[Number(o.value)].name===linked.build);
    if(matches.length===1)filterCatalog('version',{suggestedBuild:state.items[Number(matches[0].value)]});
  }
  if(hasLinked)revealPanel('firmware-choices');
  if(hasLinked||$('artifact').value){updateDownload();updateFirmwareSelectionSummary();controls();}
  if(state.boardDetected&&state.device)selectDetectedBoard();
  else if(state.recoveryDetectionRequested&&!state.recoveryManual&&!state.migration&&!state.recovery&&!state.espRecovery&&(state.port||$('installed-identity').value.trim()))matchInstalledRecovery($('installed-identity').value.trim());
  await preparedWirelessReady;
  restoreWirelessCatalogSelection();
  if(state.loaderDetection)controls();
}).catch(error=>{$('artifact').replaceChildren(new Option('Catalog unavailable · choose local firmware',''));$('catalog-status').textContent=error.message;controls();});
subscribeIpLocation(location => {
  presetIpLocation = location;
  if (radioSettingsAvailable()) refreshRadioPresetSuggestions('radio-preset', 'radio-preset-location');
  if (wadameshConfigTargetCurrent(state.wadameshConfigTarget)) refreshRadioPresetSuggestions('wadamesh-config-preset', 'wadamesh-config-timezone');
  refreshCommonRadioPreset();
});
for (const id of ['radio-preset', 'wadamesh-config-preset', 'quick-node-map-toggle']) {
  whenVisible($(id), () => { void requestIpLocation().catch(() => {}); });
}
whenVisible($('quick-radio-preset'), () => {
  void requestIpLocation().catch(() => {});
  void showCommonRadioPresets().catch(error=>notice(error.message,true));
});
mountMeshCoreKeygen($, download);
controls();
