export LAB="$HOME/cloudsec-review"
export TF_DATA_DIR="$LAB/.tfdata"
export AWS_EC2_METADATA_DISABLED=true

if test -f "$HOME/cloudsec-venv/bin/activate"; then
    source "$HOME/cloudsec-venv/bin/activate"
fi
export PATH="/usr/local/bin:$PATH"
export DS="/home/lab/cloudsec-review/tools/scap-security-guide-0.1.83/ssg-ubuntu2404-ds.xml"
export PROFILE="xccdf_org.ssgproject.content_profile_cis_level1_server"
