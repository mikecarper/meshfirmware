import test from 'node:test';
import assert from 'node:assert/strict';
import {commonCliRestorePreview,restoreCommonCli} from '../src/common-cli.js';
import {g3Regions} from './fixtures/g3-regions.js';

const key='11'.repeat(32);
const regions=()=>({schema:'org.meshfirmware.regions/v1',entries:[],wildcardFloodAllowed:false,home:'*',default:null});
const source=(data=regions())=>({role:'common-cli',publicKey:key,replies:{'get role':'> repeater',board:'Board','get name':'> Same',region:'*^ F\n'},regions:{state:'complete',data}});
function radio({truncated=false,failSave=false,changeIdentity=false,changeName=false}={}){
  const state={key,name:'Same',wildcardFloodAllowed:true,home:'*',default:null,entries:[]},calls=[];
  const find=name=>name==='*'?{name:'*',parent:'*',floodAllowed:state.wildcardFloodAllowed}:state.entries.find(row=>row.name===name);
  const tree=()=>{let text='';const visit=(name,depth)=>{const row=find(name);text+=' '.repeat(depth)+name+(state.home===name?'^':'')+(row.floodAllowed?' F':'')+'\n';for(const child of state.entries.filter(item=>item.parent===name))visit(child.name,depth+1);};visit('*',0);return text;};
  return {calls,state,async command(command){
    calls.push(command);if(command==='get public.key')return '> '+state.key;if(command==='get role')return '> repeater';if(command==='board')return 'Board';if(command==='get name')return '> '+state.name;
    if(command==='get config.cap')return 'Unknown command';
    if(command==='region')return 'region\r\n  -> '+(truncated?'x'.repeat(159):tree())+'\r\n';
    if(command==='region home')return 'home is '+state.home;if(command==='region default')return 'default scope is '+(state.default??'<null>');
    if(command.startsWith('region get ')){const row=find(command.slice(11));return row?' '+row.name+(row.parent==='*'?'':` (${row.parent})`)+(row.floodAllowed?' F':''):'Err - unknown region';}
    if(command.startsWith('region list ')){const all=[find('*'),...state.entries],allowed=command.endsWith('allowed');return all.filter(row=>row.floodAllowed===allowed).map(row=>row.name).join(',')||'-none-';}
    if(command.startsWith('set name ')){state.name=command.slice(9);return 'OK';}
    if(command.startsWith('region ')){
      if(changeName)state.name='Changed';if(changeIdentity)state.key='22'.repeat(32);
      const [,verb,name,parent='*']=command.split(' ');
      if(verb==='save')return failSave?'Err - save failed':'OK';
      if(verb==='put'){const row=find(name);if(name==='*')throw Error('Wildcard must not be recreated');if(row){row.parent=parent;row.floodAllowed=true;}else state.entries.push({name,parent,floodAllowed:true});return 'OK - (flood allowed)';}
      if(verb==='allowf'||verb==='denyf'){const row=find(name);assert.ok(row);if(name==='*')state.wildcardFloodAllowed=verb==='allowf';else row.floodAllowed=verb==='allowf';return 'OK';}
      if(verb==='home'){state.home=name;return 'home is now '+name;}
      if(verb==='default'){state.default=name==='<null>'?null:name;if(state.default)find(state.default).floodAllowed=true;return 'default scope is now '+name;}
    }
    throw Error('Unexpected test command');
  }};
}
const setters=link=>link.calls.filter(command=>/^(?:region (?:put |allowf |denyf |home |default |save$)|set )/.test(command));

test('typed regions replace the legacy manual-only report and precede radio settings in the restore plan',()=>{
  const preview=commonCliRestorePreview(source());assert.deepEqual(preview.operations.map(row=>row.id),['regions','name']);assert.ok(!preview.skipped.some(row=>row.id==='region'));assert.ok(preview.warnings.some(text=>/merg/i.test(text)));
});

test('regions are preflighted and saved first; subsequent values are reread rather than skipped from stale evidence',async()=>{
  const link=radio({changeName:true}),result=await restoreCommonCli(link,source());assert.ok(result.restored.some(row=>row.id==='regions'));assert.ok(result.restored.some(row=>row.id==='name'));assert.equal(link.state.wildcardFloodAllowed,false);assert.equal(link.state.name,'Same');
  const firstMutation=link.calls.findIndex(command=>setters({calls:[command]}).length);assert.ok(link.calls.indexOf('get name')<firstMutation);assert.ok(link.calls.indexOf('region save')<link.calls.indexOf('set name Same'));assert.ok(link.calls.filter(command=>command==='get name').length>=3);
});

test('an unsupported or truncated target region export is skipped without region writes while other settings can restore',async()=>{
  const link=radio({truncated:true});link.state.name='Before';const result=await restoreCommonCli(link,source());assert.ok(result.skipped.some(row=>row.id==='regions'));assert.deepEqual(setters(link),['set name Same']);assert.equal(link.state.name,'Same');
});

test('G3 six-region restore distinguishes save errors, timeouts and unknown replies and continues with a fresh read',async()=>{
  const {data,raw}=g3Regions();
  for(const [answer,detail] of [
    ['OK',null],['Err - save failed',/Err - save failed/],['',/No reply within 12s/],
    ['Error: save unconfirmed; changes may be active; reboot may differ',/unconfirmed save/],
    ['Error: radio maintenance pending; retry shortly',/busy with maintenance/],
    ['private-data',/unexpected reply/],['private-data\r\n  -> OK',/Multiple lines/],
  ]){
    const link=radio({changeName:true}),original=link.command,backup=source(data),messages=[];
    backup.replies.region=raw;
    link.command=async command=>{
      const value=await original(command);
      return command==='region save'?command+'\r\n  -> '+answer+'\r\n':value;
    };
    const result=await restoreCommonCli(link,backup,{},(_value,message)=>messages.push(message));
    const save=link.calls.indexOf('region save'),name=link.calls.indexOf('set name Same');
    assert.equal(link.calls.filter(c=>c==='region save').length,1);
    assert.equal(link.state.entries.length,6);
    assert.equal(link.state.entries.find(row=>row.name==='mediamesh').floodAllowed,false);
    assert.ok(name>save&&link.calls.slice(save+1,name).includes('get name'));
    assert.ok(link.calls.slice(save+1,name).includes('get public.key'));
    assert.equal(link.state.name,'Same');
    assert.ok(messages.includes('Checked public region 6/6'));
    assert.doesNotMatch(JSON.stringify({result,messages}),/private-data/);
    if(detail){
      assert.deepEqual(result.failed.map(row=>row.id),['regions']);
      assert.match(result.failed[0].reason,/region save/);
      assert.match(result.failed[0].reason,detail);
      assert.ok(messages.some(message=>detail.test(message)));
      assert.deepEqual(result.restored.map(row=>row.id),['name']);
    }else{
      assert.deepEqual(result.failed,[]);
      assert.deepEqual(result.restored.map(row=>row.id),['regions','name']);
    }
  }
});

test('a disconnect or changed identity during a region save prevents further writes',async()=>{
  for(const disconnected of [true,false]){
    const link=radio({failSave:true}),original=link.command;
    link.state.name='Before';
    link.command=async command=>{
      if(command==='region save'){
        if(disconnected)throw Error('unexpected private detail');
        link.state.key='22'.repeat(32);
      }
      return original(command);
    };
    await assert.rejects(restoreCommonCli(link,source()),disconnected?/USB communication failed during region save/:/identity changed/);
    assert.ok(!link.calls.includes('set name Same'));
  }
});

test('G3 repeater accepts GPS float rounding and reports a real mismatch while restoring subsequent settings',async()=>{
  for(const mismatch of [false,true]){
    const backup=source(),link=radio(),original=link.command,options=new Map();
    Object.assign(backup.replies,{board:'Station G3 ESP32','get lat':'> 47.6062011','get lon':'> -122.4499969','get repeat':'> on'});
    const values={lat:'0',lon:'0',repeat:'off'};
    link.command=async(command,ms,flags)=>{
      options.set(command,{ms,...flags});
      if(command==='board')return 'Station G3 ESP32';
      const [verb,field,value]=command.split(' ');
      if(!Object.hasOwn(values,field))return original(command);
      link.calls.push(command);
      if(verb==='get')return command+'\r\n  -> > '+values[field]+'\r\n';
      values[field]=field==='lat'?(mismatch?'47.6061935':'47.6061973'):field==='lon'?'-122.4500045':value;
      return command+'\r\n  -> OK\r\n';
    };
    let attempts=0;
    const restore=()=>restoreCommonCli(link,backup,{beforeWrite:()=>attempts++});
    if(mismatch){
      const result=await restore();
      assert.deepEqual(result.failed.map(row=>row.id),['lat']);
      assert.match(result.failed[0].reason,/did not match/);
      assert.equal(values.repeat,'on');assert.equal(values.lon,'-122.4500045');
    }else{
      const result=await restore();
      assert.deepEqual(result.restored.map(row=>row.id),['regions','name','lat','lon','repeat']);
      assert.equal(values.repeat,'on');
      await restore();
      assert.deepEqual(setters(link).filter(c=>c.startsWith('set ')),['set lat 47.6062011','set lon -122.4499969','set repeat on']);
    }
    assert.ok(link.calls.indexOf('region save')<link.calls.indexOf('set lat 47.6062011'));
    assert.equal(attempts,setters(link).length);
    assert.equal(options.get('region').framedReply,false);
    for(const command of ['get public.key','get lat','region get *','region save'])assert.equal(options.get(command).framedReply,true);
    assert.equal(options.get('region save').ms,12000);
  }
});

test('region mutations retain the CommonCLI target identity guard before the next write',async()=>{
  const link=radio({changeIdentity:true});await assert.rejects(restoreCommonCli(link,source()),/identity changed/);assert.equal(setters(link).length,1);assert.ok(!link.calls.includes('region save'));assert.ok(!link.calls.includes('set name Same'));
});
