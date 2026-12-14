extends RefCounted
# First-session checklist: credit each successful physical interaction once.
const IDS=["lights","pickup","bench","lathe"]
const TEXT=["Turn on the shop lights","Pick up the ratchet","Set the ratchet on the workbench","Inspect the lathe"]
const START=250
const REWARD=75
var done:Dictionary={}
var balance=START
var paid=false
func reset():
 done.clear();balance=START;paid=false
func count()->int:return done.size()
func complete()->bool:return count()==IDS.size()
func record(id:String)->bool:
 if not id in IDS or done.has(id):return false
 if id=="bench" and not done.has("pickup"):return false
 done[id]=true
 if complete() and not paid:
  balance+=REWARD;paid=true
 return true
func next_text()->String:
 for i in range(IDS.size()):
  if not done.has(IDS[i]):return TEXT[i]
 return "Shop ready. Make it yours."
func notes()->String:
 var lines=PackedStringArray()
 for i in range(IDS.size()):
  lines.append(("✓  " if done.has(IDS[i]) else "○  ")+TEXT[i])
 lines.append("")
 lines.append("Reward: $75 collected" if paid else "Reward: $75 on completion")
 return "\n".join(lines)
func validate()->bool:
 reset()
 var ok=not record("bench") and not record("invalid") and record("lights") and not record("lights") and record("pickup") and record("bench") and balance==START and record("lathe") and complete() and balance==START+REWARD and not record("lathe")
 reset()
 if ok:print("STARTER SHIFT PASS four unique actions and single reward")
 return ok
