extends Node3D
# World beds are mixed by location; discrete sounds originate in 3D.
# Source WAVs are original generated assets, transferred with the build.
const ROOT="res://assets/generated/audio/"
const NAMES=["wind","birds","crickets","hum","step_concrete_0","step_concrete_1","step_concrete_2","step_grass_0","step_grass_1","step_grass_2","step_gravel_0","step_gravel_1","step_gravel_2","switch","metal","door"]
var streams:Dictionary={}
var beds:Dictionary={}
var fx:Array[AudioStreamPlayer3D]=[]
var next_voice=0
var step_index=0
var distance=0.0
var inside=false
var night=false
var powered=true
var running=false
func setup():
 for key in NAMES:
  var path=ROOT+key+".wav"
  if not ResourceLoader.exists(path):push_error("Missing audio "+key);continue
  var stream=load(path) as AudioStreamWAV
  if stream==null:continue
  streams[key]=stream
 for key in ["wind","birds","crickets","hum"]:
  if not streams.has(key):continue
  var loop=streams[key].duplicate() as AudioStreamWAV
  loop.loop_mode=AudioStreamWAV.LOOP_FORWARD;loop.loop_begin=0
  loop.loop_end=int(round(loop.get_length()*loop.mix_rate))
  if key=="hum":
   var source=AudioStreamPlayer3D.new();add_child(source);source.position=Vector3(0,2.35,-1.6);source.stream=loop;source.unit_size=2.5;source.max_distance=13.0;source.volume_db=-55;beds[key]=source
  else:
   var source=AudioStreamPlayer.new();add_child(source);source.stream=loop;source.volume_db=-55;beds[key]=source
 for i in range(8):
  var v=AudioStreamPlayer3D.new();add_child(v);v.unit_size=1.4;v.max_distance=18.0;fx.append(v)
func start():
 running=true
 for source in beds.values():source.play()
func set_context(n:bool,i:bool,l:bool):
 night=n;inside=i;powered=l
func tick(dt:float):
 if not running:return
 var target={"wind":-31.0 if inside else -19.0,"birds":-55.0 if night else (-38.0 if inside else -23.0),"crickets":(-37.0 if inside else -22.0) if night else -55.0,"hum":-28.0 if powered else -55.0}
 for key in beds:
  var source=beds[key];source.volume_db=lerpf(source.volume_db,target[key],1.0-exp(-2.2*dt))
func effect(key:String,at:Vector3):
 if not running or not streams.has(key):return
 var voice=fx[next_voice];next_voice=(next_voice+1)%fx.size()
 voice.stop();voice.global_position=at;voice.stream=streams[key];voice.pitch_scale=randf_range(.94,1.06)
 voice.volume_db=-9.0 if key.begins_with("step") else -6.0
 voice.play()
func walked(delta:float,grounded:bool,surface:String,at:Vector3):
 if not grounded or delta<.002:return
 distance+=delta
 if distance>=.66:
  distance=fmod(distance,.66);effect("step_"+surface+"_"+str(step_index%3),at+Vector3.UP*.08);step_index+=1
func validate()->bool:
 if streams.size()!=NAMES.size() or beds.size()!=4 or fx.size()!=8:
  print("AUDIO FAIL streams=",streams.size()," beds=",beds.size());return false
 for key in streams:
  if streams[key].get_length()<.05:return false
 for key in beds:
  if beds[key].stream.loop_mode!=AudioStreamWAV.LOOP_FORWARD:return false
 print("AUDIO PASS streams=",streams.size()," ambient loops=4 positional voices=8")
 return true
