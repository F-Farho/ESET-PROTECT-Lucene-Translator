// Tenant observations supplied by the analyst. Results apply to the tested data/scope.
export const verified=[
 ["exact-rule","Find the exact rule Account Discovery - Local [F1100a]",'rule.name:"Account Discovery - Local [F1100a]"',true],
 ["partial-rule","Find rule names containing Account Discovery",'rule.name:*Account\\ Discovery*',true],
 ["host-rule","Find Account Discovery - Local [F1100a] on computer xxxxx",'host.name:"xxxxx" AND rule.name:"Account Discovery - Local [F1100a]"',true],
 ["prefix","Find rule names starting with Account",'rule.name:Account*',true],
 ...["Account","Discovery","Local","F1100a"].map(word=>["title-"+word,"Find rule names containing "+word,"rule.name:*"+word+"*",true]),
 ["two-words","Find rule names containing Account and Discovery",'rule.name:(*Account* AND *Discovery*)',true],
 ["host-two-words","Find Account and Discovery rule names on computer xxxxx",'host.name:"xxxxx" AND rule.name:(*Account* AND *Discovery*)',true],
 ["host-two-rules","Find either exact rule on computer xxxxx",'host.name:"xxxxx" AND rule.name:("System Network Configuration Discovery [F1108a]" OR "Account Discovery - Local [F1100a]")',true],
 ["two-ids","Find rule IDs F1100a or F1108a",'rule.name:(*F1100a* OR *F1108a*)',true],
 ["scheduled","Find exact rule Scheduled Script Task Started [F0442]",'rule.name:"Scheduled Script Task Started [F0442]"',true],
 ["id-c0460","Find rule ID C0460",'rule.name:*C0460*',true],
 ...["eset.rule","eset.blockedurl","eset.antivirus","eset.firewall","paloalto.panos.threat","azure.entraid"].map(value=>["dataset-"+value,"Find indicators from dataset "+value,'event.dataset:"'+value+'"',true]),
 ["time","Find events between 2026-07-01T00:00:00Z and 2026-07-21T23:59:59Z",'@timestamp:[2026-07-01T00:00:00Z TO 2026-07-21T23:59:59Z]',true],
 ...[[1,39],[40,69],[70,100]].map(([a,b])=>["score-"+a,"Find risk score between "+a+" and "+b,"event.risk_score:["+a+" TO "+b+"]",true]),
 ...["net","exe"].map(word=>["cmd-"+word,"Base command-line term "+word,"process.command_line:*"+word+"*",true]),
 ["cmd-both","Base command-line net and exe",'process.command_line:(*net* AND *exe*)',true],
 ...["cmd","bat","exe"].map(word=>["host-cmd-"+word,"Base command line "+word+" on XXXXX",'host.hostname:XXXXX AND process.command_line:*'+word+'*',true]),
 ["text-netlogon","Find command-line text containing netlogon",'process.command_line.text:*netlogon*',true],
 ["free-test","Free-text search test",'test',true],
 ["host-free-test","Free-text test on XXXXX",'host.hostname:XXXXX AND test',true],
 ...["bat","cmd","exe"].map(word=>["argument-"+word,"Trigger argument term "+word,"eset.triggering_event.argument:*"+word+"*",true]),
 // Negative observations are deliberately retained so they cannot become success examples.
 ...["rule.name:Account","rule.name:Discovery",'rule.name:"Account Discovery"',"rule.name:*Account Discovery*", 'rule.name:"*Account Discovery*"',
 "process.command_line:net","process.command_line:exe","process.command_line:*net.exe*","process.command_line:*windows*",
 "process.command_line:*syswow64*","process.command_line:*user*","process.command_line:*test*","process.command_line:*netlogon*",
 "process.command_line:*system32*","process.command_line:*Winmgmt*","process.command_line:*svchost*","process.command_line:*netsvcs*",
 "eset.triggering_event.argument:*netlogon*","eset.triggering_event.argument:*cmd.exe*","eset.triggering_event.argument:*HPAudioAnalytics*"
 ].map((query,i)=>["negative-"+i,"Returned no matches in tenant test",query,false])
].map(([id,english,query,works])=>({id,english,query,works}));
export function saved(request){
 const normalized=text=>text.trim().replace(/[?]$/,"").replace(/\s+/g," ");
 return verified.find(item=>item.works&&normalized(item.english)===normalized(request));
}
