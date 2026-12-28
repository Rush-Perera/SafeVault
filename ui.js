const $=selector=>document.querySelector(selector);
const form=$('#access'), note=$('output');
let registering=false;
async function request(path,fields){
  const response=await fetch(path,fields?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(fields)}:{});
  const data=await response.json();
  if(!response.ok)throw new Error(data);
  return data;
}
function mode(create){
  registering=create;
  $('#mail').hidden=!create;
  form.elements.email.required=create;
  form.elements.email.disabled=!create;
  form.elements.password.autocomplete=create?'new-password':'current-password';
  $('#action').textContent=create?'Create account':'Sign in';
  $('#mode').textContent=create?'Back to sign in':'Create account';
  note.textContent='';
}
function display(user){
  form.hidden=!!user;
  $('#account').hidden=!user;
  $('#user').textContent=user?.Username??'';
  $('#info').textContent=user?user.Email+' · '+user.Role:'';
  $('#list').hidden=user?.Role!=='Admin';
  $('ul').replaceChildren();
}
function fail(e){note.textContent=e.message;}
mode(false);
$('#mode').onclick=()=>mode(!registering);
form.onsubmit=async e=>{
  e.preventDefault();
  const create=registering;
  const data=Object.fromEntries(new FormData(form));
  form.elements.password.value='';
  try{
    const message=await request(create?'/register':'/login',data);
    if(create)mode(false);else display(await request('/me'));
    note.textContent=message;
  }catch(err){fail(err);}
};
$('#list').onclick=async()=>{
  try{
    const rows=await request('/admin');
    $('ul').replaceChildren(...rows.map(row=>{
      const item=document.createElement('li');
      item.textContent=row.Username+' · '+row.Role;
      return item;
    }));
  }catch(err){display(null);fail(err);}
};
$('#logout').onclick=async()=>{
  try{note.textContent=await request('/logout',{});display(null);form.reset();}
  catch(err){fail(err);}
};
request('/me').then(display).catch(()=>display(null));
setInterval(()=>{if(!form.hidden)return;request('/me').catch(()=>{display(null);note.textContent='Please sign in again.';});},30000);
