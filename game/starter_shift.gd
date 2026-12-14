extends RefCounted
# No money for touching your own stuff. This is project preparation.
const IDS=["inspect","bore","bench","parts"]
const TEXT=["See what I bought.","Look through all four bores.","Get the ratchet on the bench.","Make a parts and tools list."]
const START=250
var done:Dictionary={}
var balance=START
func reset():
 done.clear();balance=START
func count()->int:return done.size()
func complete()->bool:return count()==IDS.size()
func record(id:String)->bool:
 if not id in IDS or done.has(id):return false
 if id=="bore" and not done.has("inspect"):return false
 if id=="parts" and not done.has("bore"):return false
 done[id]=true;return true
func next_text()->String:
 for i in range(IDS.size()):
  if not done.has(IDS[i]):return TEXT[i]
 return "Next: measure and clean the block."
func notes()->String:
 var lines=PackedStringArray(["Used four-cylinder. No history.","Bought it cheap. Need to see what I've got.",""])
 for i in range(IDS.size()):
  lines.append(("✓  " if done.has(IDS[i]) else "○  ")+TEXT[i])
 if done.has("bore"):
  lines.append("");lines.append("Need: cleaner, bore gauge, micrometer,");lines.append("gaskets. Don't order pistons until measured.")
 return "\n".join(lines)
func validate()->bool:
 reset()
 var ok=not record("bore") and not record("parts") and not record("invalid") and record("inspect") and not record("inspect") and record("bore") and record("bench") and record("parts") and complete() and balance==START and not record("parts")
 reset()
 if ok:print("NIGHT PROJECT PASS actual prep flags; no artificial reward; balance $250")
 return ok
