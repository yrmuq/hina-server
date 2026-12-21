const el = selector => document.querySelector(selector);
let token;
async function request(path, body) {
  el("p").textContent = "";
  const headers = {"Content-Type":"application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(path, {method:"POST", headers, body:JSON.stringify(body)});
  if (response.status === 401 && token) location.reload();
  if (!response.ok) throw Error("Request failed (" + response.status + ")");
  return response.json();
}
window.onunhandledrejection = event => { el("p").textContent = event.reason.message };
async function manage(action, id) {
  const result = await request("/manage", {action,id});
  if (result.invite) { clearTimeout(window.clearInvite); window.clearInvite=setTimeout(()=>el("output").replaceChildren(),60000); el("output").textContent=result.invite; return; }
  el("div").replaceChildren();
  for (const user of result.users) {
    const row = document.createElement("article");
    row.textContent = user.login + " · Sessions " + user.sessions + "  ";
    for (const op of [user.disabled ? "enable" : "disable","revoke"]) {
      const button = document.createElement("button");
      button.textContent = op;
      button.onclick = () => { if(confirm(op+" · "+user.login+"?")) return manage(op,user.id); };
      row.append(button);
    }
    el("div").append(row);
  }
  function section(title) {
    const heading=document.createElement("h3");
    heading.textContent=title;
    el("div").append(heading);
  }
  section("Devices and integrations");
  for (const device of result.devices) {
    const row=document.createElement("article");
    row.textContent=[device.login,device.label,device.kind,device.scope,device.write?"read/write":"read only","expires "+new Date(device.expires).toLocaleString()].filter(Boolean).join(" · ");
    const button=document.createElement("button");
    button.textContent="Disconnect";
    button.onclick=()=>{ if(confirm("Disconnect "+device.login+" · "+device.kind+"?"))return manage("revoke_device",device.id); };
    row.append(button);
    el("div").append(row);
  }
  section("Recent security events");
  for (const event of result.log) {
    const line=document.createElement("article");
    line.textContent=[new Date(event.date).toLocaleString(),event.actor,event.action,event.subject].filter(Boolean).join(" · ");
    el("div").append(line);
  }
}
el("form").onsubmit=async event=>{
  event.preventDefault();
  token=(await request("/login",Object.fromEntries(new FormData(el("form"))))).token;
  setTimeout(()=>location.reload(),900000);
  el("form").reset();el("form").hidden=true;el("section").hidden=false;
  await manage("list");
};
el("#invite").onclick=()=>manage("invite");
el("#refresh").onclick=()=>manage("list");
el("#exit").onclick=async()=>{try{await request("/manage",{action:"logout"})}finally{location.reload()}};
