// Only field-level failures can be isolated. Transport, target and approval
// errors must propagate through the restore without authorizing another write.
export class SettingFailure extends Error {}

// USB replies can echo credentials, keys or other private data. Report only
// known protocol outcomes, never interpolate the command arguments or reply.
export function replyProblem(text){
  if(!text)return 'No reply from the radio.';
  if(/^err - save failed$/i.test(text))return 'The radio replied “Err - save failed”.';
  if(/^(?:error|err)[: -]+save unconfirmed(?:; changes may be active)?; reboot may differ$/i.test(text))
    return 'The radio reported an unconfirmed save. Changes may be lost after restart.';
  if(/^(?:error|err)[: -]+radio maintenance pending; retry shortly$/i.test(text))
    return 'The radio was busy with maintenance. Retry after it finishes.';
  if(/^err - region table full$/i.test(text))return 'The radio’s region table is full.';
  if(/^err - unknown parent$/i.test(text))return 'The radio could not find the parent region.';
  if(/^err - unknown region$/i.test(text))return 'The radio could not find the region.';
  if(/^err - unable to put$/i.test(text))return 'The radio could not add the region.';
  if(/^(?:unsupported|unknown (?:command|setting))\b/i.test(text))return 'The radio does not support this command.';
  if(/^(?:err|error|invalid|usage)\b/i.test(text))return 'The radio rejected the command.';
  if(text.includes('\n'))return 'Multiple lines came back. The reply could not be verified.';
  return 'The radio returned an unexpected reply.';
}
