# Project Glass
Rocky Xiong, Yohannis Alem, Yasir Said, Tommy Fenske
## Instruction
1. Install zeek onto your linux device or virtual machine
    1. then continue to the Zeek setup to config zeek and start zeek
2. Install Snort 3 onto your linux device or virtual machine
   1. then continue to the Snort Setup to setup snort
3. Then launch the app through the main after you installed all the dependencies to your IDE
   1. if you followed the setup you don't need to change the location of the logs. in the config file
   2. if the app doesn't run after running src/main.py then make sure that you have your virtual environment active and that you installed all the dependencies with `pip install -r requirements.txt`

## Getting  your Network interface
1. you simply type `ip -br addr`
2. then find the one that has UP should look like the example here 
   1. `enp4s0   UP       10.0.0.x/24`
   2. the use the one in the location of enp4s0


## Snort Setup
After installing Snort 3

We have provided a snort.lua that you can run directly in our lua folder.
to run  it without having to configure your own you will have to.
1. then follow steps 4 - 6 to create a directory for your logs
2. then to run it you will type `sudo snort -c (diretory of proejct)/lua/snort.lua -i (your network interface) -A alert_json -l /var/log/snort`
3. you should now see that snort is running and to stop it you press `ctrl-c`

or alternatively you can set up your own Snort from your default snort location
1. use `sudo find / -nam snort.lua 2>/dev/null` to find the location of the snort.lua file
2. typically it should be in `/usr/local/etc/snort/snort.lua`
3. then open the file with `sudo nano /usr/local/ect/snort/snort.lua` Note you may have to use your own directory if you didn't use the default
4. then scroll all the way to the end and add the following code

`alert_json =
{
    file = true,
    fields = 'timestamp iface src_addr src_port dst_addr dst_port proto action msg priority class sid'
}`

5. Then create your directory using `sudo mkdir -p /var/log/snort`
6. then permission to snort to be able to write with `sudo chmod 755 /var/log/snort`
7. to run snort you will type `sudo snort -c /usr/local/etc/snort/snort.lua -i (your network interface) -A alert_json -l /var/log/snort`
8. 

## Zeek Setup

After installing zeek you will now create a directory for zeek to export to. This will all be done in your linux terminal
1. create a directory with `sudo mkdir -p /var/log/zeek`
2. Give Zeek permission to writer there with
   1. `sudo chown -R root:root /var/log/zeek`
   2. `sudo chmod 7555 /var/log/zeek`
3. Configure ZeekControl log directory
   1. if you used default install we would config using `sudo nano /opt/zeek/etc/zeekctl.cfg`
   2. then find the settings variable `LogDir = ${LOGS}`
   3. and change that to `LogDir = /var/log/zeek`
4. Configure the logs to export in JSON format by
   1. using `sudo nano /opt/zeek/share/zeek/site/local.zeek`
   2. then by adding `@load policy/tuning/json-logs` to the end allows us to create log traffic in json format
5. Then we will Configure the network interface
   1. begin with `typing ip -br addr`
   2. then you will find `(network interface) UP (your localip)`
   3. we will be using the network interface
   4. type `sudo nano /opt/zeek/etc/node.cfg`
   5. you will be in a file and see
   6. `[zeek]` `type=standalone` `host=localhost` `interface=eth0`
   7. look for the interface and change it to `interface=(your network interface)`
6. then to zeek run the command `sudo /opt/zeek/bin/zeekctl`
7. you will then be in the zeek contorl terminal where you can write `start` to start zeek
   1. Note to stop zeek you write `stop` while in the zeekctl terminal
   2. to check on the status of zeek and if it has crashed you type `status` into the zeekctl terminal
8. Or alternatively you can make it log directly using
   1. `sudo zeek -i (network interface) Log::default_logdir=/var/log/zeek`
   2. replace the network interface with something like enp4s0, you can find it when typing `ip a` in your linux terminal