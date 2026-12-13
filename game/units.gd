extends RefCounted
const FOOT=0.3048
const INCH=0.0254
static func ft(n: float)->float:return n*FOOT
static func inch(n: float)->float:return n*INCH
static func length_label(m: float)->String:
 var n=roundi(m/INCH)
 return "%d ft %d in"%[int(n/12.0),n%12]
