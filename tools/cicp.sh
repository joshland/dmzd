#!/bin/bash


for x in  10.77.5.160 10.77.5.161 10.77.5.162 10.77.5.163 10.77.5.164 10.77.5.165 10.77.5.175  10.77.9.160 10.77.9.161 10.77.9.162 10.77.9.163  10.77.5.180 10.77.5.181 10.77.5.182 10.77.5.183; do
	ssh-copy-id -i ~/.ssh/id_ci.pub ${x}
	rsync -arv *.sh *.py ${x}:tools
	rsync ../packaging/ci/prepare-ci-node.sh ${x}:
	rsync -arvc ~/_git/forgejo-runner-formula/ ${x}:forgejo-runner
done
