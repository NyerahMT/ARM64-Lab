extends Node3D
# World beds are mixed by location; discrete sounds originate in 3D.
# Source WAVs are original generated assets, transferred with the build.
const ROOT="res://assets/generated/audio/"
const NAMES=["wind","birds","crickets","hum","step_concrete_0","step_concrete_1","step_concrete_2","step_grass_0","step_grass_1","step_grass_2","step_gravel_0","step_gravel_1","step_gravel_2","switch","metal","door","traffic","dog","reward","rain_out","rain_roof","radio_blues","scrub"]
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
var dog_timer=19.0
var confirmation:AudioStreamPlayer
var radio:AudioStreamPlayer3D
var radio_enabled=true
func setup():
 for key in NAMES:
  var path=ROOT+key+".wav"
  if not ResourceLoader.exists(path):push_error("Missing audio "+key);continue
  var stream=load(path) as AudioStreamWAV
  if stream==null:continue
  streams[key]=stream
 for key in ["wind","birds","crickets","hum","traffic","rain_out","rain_roof","radio_blues"]:
  if not streams.has(key):continue
  var loop=streams[key].duplicate() as AudioStreamWAV
  loop.loop_mode=AudioStreamWAV.LOOP_FORWARD;loop.loop_begin=0
  loop.loop_end=int(round(loop.get_length()*loop.mix_rate))
  if key=="radio_blues":
   radio=AudioStreamPlayer3D.new();add_child(radio);radio.stream=loop;radio.unit_size=2.2;radio.max_distance=14.0;radio.volume_db=-15.0;beds[key]=radio
  elif key=="hum":
   var source=AudioStreamPlayer3D.new();add_child(source);source.position=Vector3(0,2.35,-1.6);source.stream=loop;source.unit_size=2.5;source.max_distance=13.0;source.volume_db=-55;beds[key]=source
  else:
   var source=AudioStreamPlayer.new();add_child(source);source.stream=loop;source.volume_db=-55;beds[key]=source
 confirmation=AudioStreamPlayer.new();add_child(confirmation)
 if streams.has("reward"):confirmation.stream=streams["reward"];confirmation.volume_db=-15
 for i in range(8):
  var v=AudioStreamPlayer3D.new();add_child(v);v.unit_size=1.4;v.max_distance=18.0;fx.append(v)
func set_radio_position(at:Vector3):
 if is_instance_valid(radio):radio.global_position=at
func toggle_radio(on:bool):
 radio_enabled=on
 if not is_instance_valid(radio):return
 if on and running:radio.play()
 elif not on:radio.stop()
func start():
 running=true
 for source in beds.values():source.play()
 if not radio_enabled and is_instance_valid(radio):radio.stop()
func set_context(n:bool,i:bool,l:bool):
 night=n;inside=i;powered=l
func tick(dt:float):
 if not running:return
 var target={"wind":-43.0 if inside else -29.0,"birds":-55.0,"crickets":-55.0,"hum":-30.0 if powered else -55.0,"traffic":-43.0 if inside else -33.0,"rain_out":-30.0 if inside else -15.0,"rain_roof":-18.0 if inside else -48.0,"radio_blues":-15.0 if inside else -30.0}
 for key in beds:
  var source=beds[key];source.volume_db=lerpf(source.volume_db,target[key],1.0-exp(-2.2*dt))
 dog_timer-=dt
 if dog_timer<=0:
  dog_timer=randf_range(28,65);effect("dog",Vector3(-14,1,24))
func confirm():
 if running and confirmation.stream!=null:confirmation.play()
func effect(key:String,at:Vector3):
 if not running or not streams.has(key):return
 var voice=fx[next_voice];next_voice=(next_voice+1)%fx.size()
 voice.stop();voice.global_position=at;voice.stream=streams[key];voice.pitch_scale=randf_range(.94,1.06)
 voice.volume_db=-17.0 if key=="dog" else (-7.0 if key.begins_with("step") else -6.0)
 voice.max_distance=55.0 if key=="dog" else 18.0
 voice.play()
func walked(delta:float,grounded:bool,surface:String,at:Vector3):
 if not grounded or delta<.002:return
 distance+=delta
 if distance>=.66:
  distance=fmod(distance,.66);effect("step_"+surface+"_"+str(step_index%3),at+Vector3.UP*.08);step_index+=1
func validate()->bool:
 if streams.size()!=NAMES.size() or beds.size()!=8 or fx.size()!=8:
  print("AUDIO FAIL streams=",streams.size()," beds=",beds.size());return false
 for key in streams:
  if streams[key].get_length()<.05:return false
 for key in beds:
  if beds[key].stream.loop_mode!=AudioStreamWAV.LOOP_FORWARD:return false
 print("AUDIO PASS streams=",streams.size()," ambient loops=8 positional voices=8")
 return true
