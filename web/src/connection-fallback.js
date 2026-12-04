// Call only from an explicitly approved, backup-considered Prepare operation
// on a qualified native ESP32 interface. Eligibility and the selected-device
// snapshot belong to the caller; this helper never chooses another USB port.
const fatalNames=new Set(['NotAllowedError','SecurityError','NotFoundError','NetworkError','InvalidStateError','AbortError']);
export function serialControlSignalError(error){
  return !['NotAllowedError','SecurityError'].includes(error?.name)
    && /\bFailed to set control signals\b/i.test(error?.message||'');
}

// A reset may already have taken effect even when its USB request fails.
// Only probe the still-selected port, without sending another reset.
export async function recoverEspRomAfterSignalError({error,close,portAvailable,connect}){
  if(!serialControlSignalError(error))throw error;
  await close();
  if(!portAvailable())return null;
  try{return await connect('no_reset',{singleReset:true});}
  catch(retryError){
    if(!serialControlSignalError(retryError)&&retryError?.romHandshakeFailed!==true)throw retryError;
    await close();
    return null;
  }
}

function mayTryAnotherMethod(error){
  return error?.romHandshakeFailed===true&&!fatalNames.has(error.name)&&!/permission|access.?denied|not.?allowed|security|secure boot|encrypt|disconnect|device (?:lost|removed)|mac.*(?:changed|mismatch)|unsupported.*chip|stub|flash/i.test(error.message||'');
}
function pendingTinyUsbHandoff(error){
  return error?.tinyUsbHandoffPending===true&&!/^(?:NotAllowed|Security|PermissionDenied|AccessDenied|InvalidAccess)Error$/i.test(error.name||'')&&!/permission|access.?denied|not.?allowed|security|secure[\s_-]*boot|encrypt/i.test(error.message||'');
}
function stale(){return new Error('The selected radio or firmware changed during connection testing. No further reset was sent.');}

// Board-specific guidance is only informational; it must never select a port,
// change a connection mode, or imply that the ROM or device identity was proved.
export function xiaoS3ManualBootAdvice({usbInfo={},model=''}={}){
  const knownUsb=usbInfo?.usbVendorId===0x2886&&usbInfo?.usbProductId===0x0059;
  const name=typeof model==='string'?model.replace(/[^a-z0-9]/gi,'').toUpperCase():'';
  const knownModel=new Set(['XIAOS3','XIAOS3WIO','SEEEDXIAOS3','SEEEDXIAOESP32S3',
    'SEEEDSTUDIOXIAOS3','SEEEDSTUDIOXIAOS3WIO']);
  if(!knownUsb&&!knownModel.has(name))return '';
  return 'If the ROM port does not appear, try a USB hub and a data-capable cable. Select the same board’s application port, choose ESP32 TinyUSB application as the bootloader connection, and retry the reset. If the ROM port still does not appear, on the XIAO ESP32-S3 hold BOOT, tap RESET, then release BOOT. In a VM, attach the newly appeared USB device to the VM. Select the same board’s ROM port, choose Already in ROM/DFU, then prepare the update again.';
}

export async function tryNativeUsbFallback({connect,close,touch,isCurrent,portAvailable,log=()=>{},preferredMode=null}={}){
  if([connect,close,touch,isCurrent,portAvailable,log].some(callback=>typeof callback!=='function'))throw new TypeError('Native USB connection testing requires bounded connection and selected-port callbacks.');
  if(![null,'usb_reset','tinyusb'].includes(preferredMode))throw new TypeError('The preferred native USB connection method must be usb_reset, tinyusb or null.');
  const current=()=>{if(isCurrent()!==true)throw stale();};
  const available=()=>portAvailable()===true;
  async function attempt(mode){
    current();
    if(!available())return {handoff:true};
    let closeStarted=false;
    try{
      log(mode==='no_reset'?'Testing the selected port for an already waiting ESP32 ROM; no reset is sent.':'Testing one guarded hardware USB-Serial/JTAG reset, then ESP32 ROM synchronization.');
      const result=await connect(mode,{singleReset:true});
      current();
      if(!result?.session||!result.info||typeof result.info!=='object')throw new Error('The ESP connection test returned no verified chip session.');
      if(!available()){closeStarted=true;await close();return {handoff:true};}
      log(`ESP32 ROM connection verified using ${mode}; retaining this session without another reset.`);
      return {session:result.session,info:result.info,mode};
    }catch(error){
      // Even a failed handshake can leave an open transport. An uncertain
      // close stops testing instead of opening/resetting it a second time.
      if(!closeStarted)try{await close();}catch(closeError){log(`Connection-test cleanup stopped: ${closeError.message||closeError}`);throw error;}
      current();
      if(!mayTryAnotherMethod(error))throw error;
      if(!available())return {handoff:true};
      log(`No ROM synchronization using ${mode}; that connection attempt was closed.`);
      return null;
    }
  }
  async function tinyUsbAttempt(){
    current();
    if(!available())return {handoff:true};
    log('Trying one TinyUSB control-line handoff at 115200 baud. No UART reset or nRF52 baud touch is used.');
    // Only the low-level helper can mark an interruption after the reset's
    // final control-line phase was submitted. Browser disconnect events may
    // arrive later, so tracked availability cannot disprove that handoff.
    // An early/unmarked error or any permission/security failure still stops.
    try{await touch();}
    catch(error){
      if(!pendingTinyUsbHandoff(error))throw error;
      current();
      log(`TinyUSB handoff was interrupted (${error.message||String(error)}). Delivery is uncertain; select the same radio's ROM port. No further synchronization or reset was attempted.`);
      return {handoff:true};
    }
    current();
    if(!available())return {handoff:true};
    // Some CDC endpoints retain their already granted object. Only a no-reset
    // synchronization may follow the touch; a new endpoint remains manual.
    return attempt('no_reset');
  }
  const waiting=await attempt('no_reset');
  if(waiting)return waiting;
  // A reviewed historical mode is only an ordering hint, never proof that the
  // selected endpoint entered ROM. Every result still needs an actual reply.
  for(const method of preferredMode==='tinyusb'?['tinyusb','usb_reset']:['usb_reset','tinyusb']){
    const result=method==='tinyusb'?await tinyUsbAttempt():await attempt('usb_reset');
    if(result)return result;
  }
  const error=new Error('Automatic native USB connection tests did not reach the ROM bootloader. Choose the bootloader connection manually. No erase or firmware write was sent.');
  error.connectionFallbackExhausted=true;
  throw error;
}
