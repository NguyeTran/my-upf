#!/usr/bin/env bash
# Runs free5GC exactly like ~/free5gc/run.sh, but WITHOUT the free5GC UPF, so that myupf takes its place.
# Start myupf first (it must answer the SMF's Association Setup), then run this script in another terminal.
#   Terminal 1: cd ~/myupf && sudo ./upf
#   Terminal 2: ~/myupf/scripts/run-core-noupf.sh
cd ~/free5gc || exit 1
# Copy run.sh without the block that starts ./bin/upf (from "./bin/upf" to the line adding its PIDs)
sed -e '/\.\/bin\/upf/,/PID_LIST+=(\$SUDO_UPF_PID \$UPF_PID)/d' run.sh > run-noupf.sh
chmod +x run-noupf.sh
exec ./run-noupf.sh "$@"
