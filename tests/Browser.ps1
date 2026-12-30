# Probe: what real browsers do with a hijack that is taken out of the profile
param([string]$Only = 'Chrome')
$ErrorActionPreference = 'Continue'
$js = "$PSScriptRoot\browser.js"
foreach ($b in @(@('Chrome', "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", 'Google\Chrome'), @('Edge', "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", 'Microsoft\Edge'))) {
    if ($b[0] -ne $Only) { continue }
    "######## $($b[0]) $((Get-Item $b[1]).VersionInfo.ProductVersion)"
    $dir = "C:\hj\$($b[0])"; New-Item -ItemType Directory $dir -Force | Out-Null
    "---- set"; node $js $b[1] $dir set http://quick-search.invalid/
    "---- open again: is it kept?"; node $js $b[1] $dir show
    node -e @'
const fs=require('fs');const d=process.argv[1]+'/Default/';
for(const f of ['Preferences','Secure Preferences']){let o;try{o=JSON.parse(fs.readFileSync(d+f,'utf8'))}catch(e){console.log(f,''+e);continue}
 console.log(f,'keys:',['homepage','homepage_is_newtabpage','session','default_search_provider','default_search_provider_data'].filter(k=>o[k]!==undefined).map(k=>k+'='+JSON.stringify(o[k]).slice(0,160)).join('\n   '));
 for(const [i,x] of Object.entries((o.extensions||{}).settings||{})) console.log('  ext',i,x.location,x.path,(x.manifest||{}).name);
 delete o.homepage;delete o.homepage_is_newtabpage;if(o.session){delete o.session.startup_urls;delete o.session.restore_on_startup}
 if(o.default_search_provider_data)delete o.default_search_provider_data;
 if(f==='Preferences'){o.profile=o.profile||{};o.profile.default_content_setting_values=Object.assign(o.profile.default_content_setting_values||{},{notifications:2})}
 fs.writeFileSync(d+f,JSON.stringify(o))}
'@ $dir
    "---- after taking it out"; node $js $b[1] $dir show
    "---- once more"; node $js $b[1] $dir show
    node -e "const o=JSON.parse(require('fs').readFileSync(process.argv[1]+'/Default/Preferences','utf8'));console.log('notifications default:',JSON.stringify((o.profile||{}).default_content_setting_values), 'reset:',JSON.stringify(o.prefs), JSON.stringify(o.default_search_provider))" $dir
    node -e "const o=JSON.parse(require('fs').readFileSync(process.argv[1]+'/Default/Secure Preferences','utf8'));console.log(Object.keys(o),Object.keys(o.protection||{}),JSON.stringify((o.protection||{}).macs||{}).slice(0,1500))" $dir
    # An extension the store delivers, then the official policy that removes it
    $id = if ($b[0] -eq 'Edge') { 'odfafepnkmbhccpbejgmiehpchacaeak' } else { 'ddkjiahejlhfcafbddmgiahcphecmpfh' }; $upd = if ($b[0] -eq 'Edge') { 'https://edge.microsoft.com/extensionwebstorebase/v1/crx' } else { 'https://clients2.google.com/service/update2/crx' }
    $has = { node -e "const fs=require('fs');for(const f of ['Preferences','Secure Preferences'])try{const o=JSON.parse(fs.readFileSync(process.argv[1]+'/Default/'+f,'utf8'));const x=((o.extensions||{}).settings||{})[process.argv[2]];console.log(f,x?JSON.stringify({l:x.location,p:x.path,dr:x.disable_reasons}):'not listed')}catch(e){}; try{console.log('files:',fs.readdirSync(process.argv[1]+'/Default/Extensions/'+process.argv[2]))}catch(e){console.log('files: none')}" $dir $id }
    New-Item "HKLM:\SOFTWARE\WOW6432Node\$($b[2])\Extensions\$id" -Force | Set-ItemProperty -Name update_url -Value $upd
    $env:STAY = '50'; "---- extension put there by a program"; node $js $b[1] $dir show | Select-Object -First 3; & $has
    New-Item "HKLM:\SOFTWARE\Policies\$($b[2])\ExtensionSettings\$id" -Force | Set-ItemProperty -Name installation_mode -Value removed
    "---- with the policy"; $env:STAY = '8'; node $js $b[1] $dir show | Select-Object -First 3; & $has
    Remove-Item "HKLM:\SOFTWARE\Policies\$($b[2])" -Recurse -Force
    "---- policy lifted, the program's entry still there"; $env:STAY = '20'; node $js $b[1] $dir show | Select-Object -First 3; & $has
    $env:STAY = ''
}
exit 0
