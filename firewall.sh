#!/bin/sh
#############################################################################################################
#                                                                                                           #
#                           ███████╗██╗  ██╗██╗   ██╗███╗   ██╗███████╗████████╗                            #
#                           ██╔════╝██║ ██╔╝╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝                            #
#                           ███████╗█████╔╝  ╚████╔╝ ██╔██╗ ██║█████╗     ██║                               #
#                           ╚════██║██╔═██╗   ╚██╔╝  ██║╚██╗██║██╔══╝     ██║                               #
#                           ███████║██║  ██╗   ██║   ██║ ╚████║███████╗   ██║                               #
#                           ╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝                               #
#                                                                                                           #
#                                 Router Firewall And Security Enhancements                                 #
#                             By Adamm -  https://github.com/Adamm00/IPSet_ASUS                             #
#                                           04/12/2026 - v9.1.3                                             #
#############################################################################################################


# shellcheck shell=busybox
export PATH="/sbin:/bin:/usr/sbin:/usr/bin:$PATH"
export LC_ALL=C

SHA256_Hash() {
	# Older Merlin platforms omit the BusyBox SHA256 applet. Native OpenSSL
	# supplies the same digest without an Entware dependency or cache migration.
	case "$#" in
		0) sha256output="$(/usr/sbin/openssl dgst -sha256)" || return 1 ;;
		1) sha256output="$(/usr/sbin/openssl dgst -sha256 < "$1")" || return 1 ;;
		*) return 1 ;;
	esac
	sha256output="${sha256output##* }"
	[ "${#sha256output}" = "64" ] || return 1
	case "$sha256output" in *[!0-9a-f]*) return 1 ;; esac
	printf '%s\n' "$sha256output"
}

#########################
#- Runtime And Logging -#
#########################

# Invoked by the EXIT trap.
# shellcheck disable=SC2329
Cleanup_Runtime() {
	cleanupstatus="$?"
	# An interrupted update must restore its staged pair before Merlin rebuilds
	# the firewall. Download and validation failures never enter this phase.
	if [ "${updateactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Rollback_Update || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	# Recover an interrupted DNS publication before domain policy recovery can
	# regenerate the configuration from its own restored registry.
	if [ "${dnsmasqactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Restore_Domain_Dnsmasq_Config || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	# A domain update retains the previous sets until its registry, cache and
	# dnsmasq state are committed. Restore that complete state on an unexpected
	# exit before removing any temporary IPSet used by the transaction.
	if [ "${domaintransactionactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		domaintransactionactive="0"
		domainrollbackcleanup="1"
		Rollback_Domain_Rule_Update || cleanupstatus="1"
		domainrollbackcleanup="0"
		trap - 0 INT TERM
	fi
	# Keep the pre-restore files until the restored policy and integrations pass.
	# Domain rollback runs first so it cannot overwrite the recovered registry.
	if [ "${backuprestoreactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Rollback_Backup_Restore || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	if [ "${policysettingactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Restore_Source_Policy_Setting || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	if [ "${iotwebactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Restore_WebUI_IOT || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	if [ "${countrypolicyactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Restore_Country_Policy || cleanupstatus="1"
		trap - 0 INT TERM
	fi
	# Uncommitted feed membership must not leave proposed cache bindings behind.
	# Retain recovery data if an I/O failure prevents restoring those records.
	if [ "${feedselectiontransactionactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		if ! Restore_Managed_Feed_Selection; then
			feedrollbackpreserve="1"
			cleanupstatus="1"
			Log error -s "Failed To Restore Malware Source Metadata - Recovery Files Retained ($TMP_DIR)"
		fi
	fi
	if [ "${backupcreateactive:-0}" = "1" ]; then
		trap - 0 INT TERM
		Finish_Backup_Publication || {
			cleanupstatus="1"
			Log error -s "Failed To Remove Unpublished Backup Point - Candidate Retained ($backuptmp)"
		}
	fi
	# Every exit path restores terminal line wrapping, including validation errors,
	# signals and read-only commands that return before the main footer.
	if [ -t 1 ] || [ -t 2 ]; then printf '\033[?7h'; fi
	case "$TMP_DIR" in
		/tmp/skynet/tmp.[0-9]*)
			if [ "${feedrollbackpreserve:-0}" != "1" ] && [ "${malwarerollbackpreserve:-0}" != "1" ] \
				&& [ "${policysettingpreserve:-0}" != "1" ] && [ "${countrypolicypreserve:-0}" != "1" ] \
				&& [ "${domainrollbackpreserve:-0}" != "1" ] && [ "${userrollbackpreserve:-0}" != "1" ] \
				&& [ "${dnsmasqpreserve:-0}" != "1" ] && [ "${iotwebpreserve:-0}" != "1" ]; then
				rm -rf "$TMP_DIR"
			else
				cleanuprecoverybase="/tmp/skynet/recovery.$$"
				cleanuprecoverydir="$cleanuprecoverybase"
				cleanuprecoverysuffix="0"
				while [ -e "$cleanuprecoverydir" ] || [ -L "$cleanuprecoverydir" ]; do
					cleanuprecoverysuffix=$((cleanuprecoverysuffix + 1))
					cleanuprecoverydir="${cleanuprecoverybase}.${cleanuprecoverysuffix}"
				done
				if mv "$TMP_DIR" "$cleanuprecoverydir"; then
					TMP_DIR="$cleanuprecoverydir"
					Log error -s "Recovery Files Retained ($TMP_DIR)"
				else
					cleanupstatus="1"
					Log error -s "Failed To Move Recovery Files - Workspace Retained ($TMP_DIR)"
				fi
			fi
		;;
	esac
	case "$backuprestoredir" in
		"${skynetloc}/.restore.$$")
			[ "${backuprestorepreserve:-0}" = "1" ] || rm -rf "$backuprestoredir"
		;;
	esac
	if [ "${backupcreateactive:-0}" != "1" ]; then
		[ -z "$backuptmp" ] || rm -f "$backuptmp"
	fi
	[ -z "$backuppointtmp" ] || rm -f "$backuppointtmp"
	[ -z "$iotlogtmp" ] || rm -f "$iotlogtmp"
	for tempfile in "$settingstmp" "$statstmp" "$downloadtmp" "$configtmp" "$saveipsettmp" "$malwareipsettmp" "$hooktmp" "$listmanifesttmp" "$feedstatustmp" "$countrymanifesttmp" "$countryfailedtmp" "$filterpublishtmp" "$dnsmasqtmp" "$dnsmasqrestore" "$sharedwhitelisttmp" "$clientouifile" "$debugneighbors" "$iotviewneighbors" "$updatetmp" "$updatewebuitmp" "$updatefirewallbackup" "$updatewebuibackup" "$actionqueue" "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp" "$actionfailedtmp" "$ruleregistrytmp" "$ruleregistryrestore" "$rulestagefile" "$rulerecords" "$rulerecordssorted" "$ruleindexstage" "$ruleindextmp" "$maintenancestatustmp" "$domainmanifeststage" "$domaincachetmp" "$webuimenutmp"; do
		if [ "${updaterecoverypreserve:-0}" = "1" ]; then
			case "$tempfile" in "$updatefirewallbackup"|"$updatewebuibackup") continue ;; esac
		fi
		[ -n "$tempfile" ] && rm -f "$tempfile"
	done
	for cleanupipset in $cleanupipsets; do
		Destroy_IPSets "$cleanupipset"
	done
	for cleanupsidecar in $rulemigrationpublished; do
		[ -n "$cleanupsidecar" ] && rm -f "$cleanupsidecar"
	done
	if [ -n "$skynetloc" ]; then
		rm -f "${skynetloc}/lists/"*.tmp."$$" "${skynetloc}/lists/".*.tmp."$$"
		rm -f "${skynetloc}/lists/rules/"*.tmp."$$" "${skynetloc}/lists/rules/".*.tmp."$$"
	fi
	Release_Log_Lock
	Release_Firewall_Lock
	Release_Lock
	rmdir /tmp/skynet 2>/dev/null
	return "$cleanupstatus"
}

# Invoked by the INT/TERM traps.
# shellcheck disable=SC2317,SC2329 # Called indirectly by the signal trap.
Handle_Cleanup_Signal() {
	trap - 0
	Cleanup_Runtime
	exit 1
}

Set_Cleanup_Traps() {
	trap Handle_Cleanup_Signal INT TERM
	trap Cleanup_Runtime 0
}

Log() {
	# initialize defaults
	logstderr="0"
	logtag="Skynet"
	logprefix=""

	# parse flags and level keywords
	while [ "$#" -gt 0 ]; do
		case "$1" in
		-s)
			# log to syslog and stderr
			logstderr="1"
			shift
			;;
		-t)
			# custom syslog tag
			shift
			if [ "$#" -gt 0 ]; then
				logtag="$1"
				shift
			fi
			;;
		info)
			logprefix="[i] "
			shift
			;;
		error)
			logprefix="[✘] "
			shift
			;;
		*)
			break
			;;
		esac
	done

	# finalize message
	logmessage="$logprefix$*"

	if ! Time_Is_Ready; then
		# Keep pre-NTP diagnostics visible without persisting incorrect timestamps.
		if [ "$logstderr" = "1" ]; then printf '%s\n' "$logmessage" >&2
		else printf '%s\n' "$logmessage"; fi
	elif [ "$logstderr" = "1" ]; then
		# logger -s echoes to stderr
		logger -s -t "$logtag" "$logmessage"
	else
		logger -t "$logtag" "$logmessage"
		echo "$logmessage"
	fi
	unset "logstderr" "logtag" "logprefix" "logmessage"
}

Time_Is_Ready() {
	[ "$(nvram get ntp_ready)" = "1" ]
}

Uptime_Seconds() {
	# Kernel uptime measures elapsed work independently of NTP clock corrections.
	read -r commanduptime _commandidle < /proc/uptime || return 1
	printf '%s\n' "${commanduptime%%.*}"
}

Wait_For_Time() {
	ntptimer="0"
	while ! Time_Is_Ready && [ "$ntptimer" -lt "300" ]; do
		ntptimer=$((ntptimer + 1))
		if [ "$ntptimer" -eq 60 ]; then
			echo
			echo "[i] Waiting For NTP To Synchronize..."
		fi
		sleep 1
	done
	if ! Time_Is_Ready; then unset "ntptimer"; return 1; fi
	unset "ntptimer"
	return 0
}

Require_Time() {
	Time_Is_Ready && return 0
	echo "[*] Router Time Is Not Synchronized - Please Try Again Shortly"
	echo
	exit 1
}

Mark_Time_Dependent_State_Pending() {
	: > "$TIME_PENDING" && chmod 600 "$TIME_PENDING"
}

Mark_Durable_State_Pending() {
	: > "$DURABLE_PENDING" && chmod 600 "$DURABLE_PENDING"
}

Record_Maintenance_Status() {
	maintenancestatustmp="${MAINTENANCE_STATUS}.tmp.$$"
	if Time_Is_Ready; then maintenancestatusepoch="$(date +%s)"; else maintenancestatusepoch="0"; fi
	printf 'M1\t%s\t%s\t%s\n' "$maintenancestatusepoch" "$1" "$2" > "$maintenancestatustmp" \
		&& chmod 600 "$maintenancestatustmp" && mv -f "$maintenancestatustmp" "$MAINTENANCE_STATUS"
}

Time_Dependent_State_Pending() {
	[ -f "$TIME_PENDING" ]
}

V8_Upgrade_Pending() {
	case "$upgradefrom" in v8.*) return 0 ;; *) return 1 ;; esac
}

Check_Lock() {
	# FD 9 owns the flock for this process. The file content is diagnostic
	# metadata only: command|pid|start_epoch.
	[ "$state_lock_held" = "1" ] && return 0
	[ ! -L "$LOCK_FILE" ] && { [ ! -e "$LOCK_FILE" ] || [ -f "$LOCK_FILE" ]; } || return 1
	exec 9<>"$LOCK_FILE"
	chmod 600 "$LOCK_FILE" || { exec 9>&-; return 1; }

	# Never queue interactive commands behind a long-running update.
	if ! flock -n 9; then
		IFS='|' read -r locked_cmd locked_pid lock_timestamp < "$LOCK_FILE"
		lockcurrenttime="$(date +%s)"

		# flock ownership is authoritative. Metadata is retained for diagnostics only;
		# a long-running feed or statistics job must never be killed by another command.
		if [ -n "$locked_pid" ] && [ -d "/proc/$locked_pid" ]; then
			lockage=$((lockcurrenttime - lock_timestamp))
			Log error -s "Lock File Detected ($locked_cmd) (pid=$locked_pid, runtime=${lockage}s) - Exiting"
			if [ "$1" = "webui" ]; then
				settingsresult="busy"
				nocfg="1"
				Generate_WebUI_Settings
				return 1
			fi
			echo
			exit 1
		else
			# A locked file without valid metadata is treated as an active owner.
			Log error -s "Lock file busy but metadata invalid (pid='$locked_pid') - another Skynet instance is running - Exiting"
			if [ "$1" = "webui" ]; then
				settingsresult="busy"
				nocfg="1"
				Generate_WebUI_Settings
				return 1
			fi
			echo
			exit 1
		fi
	fi

	# Record command, PID and acquisition time after the lock is acquired.
	printf '%s|%s|%s\n' "$0 $*" "$$" "$(date +%s)" > "$LOCK_FILE" || {
		flock -u 9 2>/dev/null
		exec 9>&-
		return 1
	}
	state_lock_held="1"
	unset "locked_cmd" "locked_pid" "lock_timestamp" "lockcurrenttime" "lockage"
}

Wait_For_Lock() {
	# Lifecycle events queue behind the current state transaction, then re-check
	# live state. Interactive commands continue to fail quickly through Check_Lock.
	[ "$state_lock_held" = "1" ] && return 0
	[ ! -L "$LOCK_FILE" ] && { [ ! -e "$LOCK_FILE" ] || [ -f "$LOCK_FILE" ]; } || return 1
	exec 9<>"$LOCK_FILE"
	chmod 600 "$LOCK_FILE" || { exec 9>&-; return 1; }
	if [ "$1" = "maintenance" ]; then
		# BusyBox flock has no timeout option. Sleep between attempts and never
		# leave an hourly invocation queued indefinitely behind another command.
		lockwaitattempts="0"
		while ! flock -n 9; do
			if [ "$lockwaitattempts" -ge 30 ]; then
				exec 9>&-
				Record_Maintenance_Status deferred state-lock || return 1
				Log info "Maintenance Deferred - Skynet Busy After 60 Seconds"
				return 1
			fi
			sleep 2
			lockwaitattempts=$((lockwaitattempts + 1))
		done
		unset lockwaitattempts
	else
		flock 9 || { exec 9>&-; return 1; }
	fi
	printf '%s|%s|%s\n' "$0 $*" "$$" "$(date +%s)" > "$LOCK_FILE" || {
		flock -u 9 2>/dev/null
		exec 9>&-
		return 1
	}
	state_lock_held="1"
}

Read_Active_Lock() {
	# Diagnostics only: report an active lock without acquiring or changing it.
	[ -f "$LOCK_FILE" ] && ! flock -n 9 9<"$LOCK_FILE" || return 1
	IFS='|' read -r lockstatuscommand lockstatuspid lockstatusepoch < "$LOCK_FILE" || return 1
	case "$lockstatusepoch" in ""|*[!0-9]*) return 1 ;; esac
	[ -n "$lockstatuspid" ] && [ -d "/proc/$lockstatuspid" ] || return 1
	lockstatusruntime="$(($(date +%s) - lockstatusepoch))"
}

Release_Lock() {
	[ "$state_lock_held" = "1" ] || return 0

	IFS='|' read -r _lockcommand lockownerpid _locktimestamp < "$LOCK_FILE"

	if [ "$lockownerpid" != "$$" ]; then
		unset "_lockcommand" "lockownerpid" "_locktimestamp"
		return
	fi

	# Only the recorded owner may release the lock file.
	: > "$LOCK_FILE"
	flock -u 9 2>/dev/null
	exec 9>&-
	state_lock_held="0"
	unset "_lockcommand" "lockownerpid" "_locktimestamp"
}

Acquire_Firewall_Lock() {
	[ "$firewall_lock_held" = "1" ] && return 0
	[ ! -L "$FIREWALL_LOCK" ] && { [ ! -e "$FIREWALL_LOCK" ] || [ -f "$FIREWALL_LOCK" ]; } || return 1
	exec 8<>"$FIREWALL_LOCK"
	chmod 600 "$FIREWALL_LOCK"
	flock 8 || { exec 8>&-; return 1; }
	firewall_lock_held="1"
}

Release_Firewall_Lock() {
	[ "$firewall_lock_held" = "1" ] || return 0
	flock -u 8 2>/dev/null
	exec 8>&-
	firewall_lock_held="0"
}

Acquire_Log_Lock() {
	[ "$log_lock_held" = "1" ] && return 0
	[ ! -L "$LOG_LOCK" ] && { [ ! -e "$LOG_LOCK" ] || [ -f "$LOG_LOCK" ]; } || return 1
	exec 7<>"$LOG_LOCK"
	chmod 600 "$LOG_LOCK"
	flock 7 || { exec 7>&-; return 1; }
	log_lock_held="1"
}

Release_Log_Lock() {
	[ "$log_lock_held" = "1" ] || return 0
	flock -u 7 2>/dev/null
	exec 7>&-
	log_lock_held="0"
}

Find_Install_Dir() {
	# Skip for installer/info commands
	case "$1" in
		install|uninstall|disable|update|restart|info) return 0 ;;
		collect) [ -d "$skynetloc" ] && [ -w "$skynetloc" ]; return "$?" ;;
	esac

	if [ ! -d "${skynetloc}" ] || [ ! -w "${skynetloc}" ]; then
		case "$1" in
			start|persist|maintenance) Wait_For_Lock "$@" || return 1 ;;
			*) Check_Lock "$@" || return 1 ;;
		esac

		installretries="10"
		installattempt="1"

		# Wait until skynetloc exists as a directory and is writable
		while [ "$installattempt" -le "$installretries" ] && { [ ! -d "$skynetloc" ] || [ ! -w "$skynetloc" ]; }; do
			Log info -s "USB install directory not ready — sleeping 10s ($installattempt/$installretries)"
			sleep 10
			installattempt=$((installattempt + 1))
		done

		# Final verification
		if [ ! -d "$skynetloc" ] || [ ! -w "$skynetloc" ]; then
			Log error -s "Problem with USB install location — please fix immediately!"
			Log error -s "To change location run: sh $0 install"
			echo
			exit 1
		fi
		unset "installretries" "installattempt"
	fi
}

# Prints in color if either stdout or stderr is a terminal, otherwise plain
Print_Colored() {
	# $1 = ANSI color code (e.g. "1;31"), $2 = text
	if [ -t 1 ] || [ -t 2 ]; then
		printf '\033[%sm%s\033[0m\n' "$1" "$2"
	else
		printf '%s\n' "$2"
	fi
}

# Specific wrappers
Red()   { Print_Colored '1;31' "$1"; }
Grn()   { Print_Colored '1;32' "$1"; }
Blue()  { Print_Colored '1;36' "$1"; }
Ylow()  { Print_Colored '1;33' "$1"; }

Print_Info_Row() {
	# Wrap long paths/values without losing content or moving the table border.
	printf '%s\n' "$2" | awk -v label="$1" '{
		gsub(/[[:cntrl:]]/, " ")
		while (length($0) > 82) {
			printf "║ %-20s │ %-82s ║\n", label, substr($0, 1, 82)
			$0=substr($0, 83); label=""
		}
		printf "║ %-20s │ %-82s ║\n", label, $0
		label=""
	}'
}

# Check if a swap file (not just partition) is active
Check_Swap() {
	grep -qsF "file" "/proc/swaps"
}

Active_Swap_Path() {
	awk '$2 == "file" {gsub(/\\040/, " ", $1); print $1; exit}' /proc/swaps
}

Swap_Required() {
	# Kernel reservations reduce usable RAM below the advertised capacity. This
	# separates 2GB-class routers from 1GB models without a model-name allowlist.
	awk '/^MemTotal:/ { found=1; exit $2 >= 1572864 } END { if (!found) exit 0 }' /proc/meminfo
}

Addon_API_Supported() {
	if [ "$addonsupportchecked" != "1" ]; then
		case "$(nvram get rc_support)" in
			*am_addons*) addonsupported="1" ;;
			*) addonsupported="0" ;;
		esac
		addonsupportchecked="1"
	fi
	[ "$addonsupported" = "1" ]
}

Validate_Syslog_Path() {
	# Log files may not exist until the next write or rotation; their directory must.
	[ "${#1}" -le 512 ] && [ -d "${1%/*}/" ] && [ ! -d "$1" ] \
		&& printf '%s\n' "$1" | awk 'NR != 1 || $0 !~ /^\/[A-Za-z0-9_.\/ ()+-]+$/ {bad=1} END {exit bad}'
}

Resolve_Syslog_Sources() {
	[ "$syslogmode" = "auto" ] || return 0
	syslogdetected=""
	# Scribe owns its filter configuration. Read only a literal destination from
	# its installed Skynet handler, and only while syslog-ng is running.
	if pidof syslog-ng >/dev/null 2>&1 && [ -f /opt/etc/syslog-ng.d/skynet ]; then
		syslogdetected="$(awk '
			/^[[:space:]]*#/ {next}
			match($0, /file[[:space:]]*\("[^"]+"/) {
				path=substr($0, RSTART, RLENGTH); sub(/^[^"]*"/, "", path); sub(/"$/, "", path)
				print path; exit
			}' /opt/etc/syslog-ng.d/skynet)"
	fi
	if ! Validate_Syslog_Path "$syslogdetected"; then
		syslogdetected=""
		for syslogpid in $(pidof syslogd); do
			# /proc arguments are NUL-separated, not a shell command string.
			syslogdetected="$(tr '\000' '\n' 2>/dev/null < "/proc/$syslogpid/cmdline" | awk '
				output {print; exit}
				$0 == "-O" {output=1; next}
				/^-O\// {print substr($0, 3); exit}
			')"
			Validate_Syslog_Path "$syslogdetected" && break
			syslogdetected=""
		done
	fi
	[ -n "$syslogdetected" ] || syslogdetected="/tmp/syslog.log"
	# Resolve Merlin's /tmp -> /jffs aliases before any in-place log cleanup.
	syslogresolved="$(readlink -f "$syslogdetected" 2>/dev/null)" || syslogresolved="$syslogdetected"
	if Validate_Syslog_Path "$syslogresolved" && Validate_Syslog_Path "${syslogresolved}-1"; then
		syslogloc="$syslogresolved"
		syslog1loc="${syslogresolved}-1"
	fi
	unset "syslogdetected" "syslogresolved" "syslogpid"
}

Check_Settings() {
	# Grab and set local version
	localver="$(Filter_Version < "$0")"

	# require config file
	if [ ! -f "$skynetcfg" ]; then
		Log error -s "Configuration File Not Detected - Please Use ( sh $0 install ) To Continue"
		return 1
	fi

	# SWAP Checks
	swaplocation="$(Active_Swap_Path)"

	if Swap_Required && ! Check_Swap; then
		Log error -s "Skynet Requires A SWAP File - Install One ( $0 debug swap install )"
		return 1
	fi

	if Swap_Required && Check_Swap && [ -z "$(grep -E 'swapon [^#]+' /jffs/scripts/post-mount | cut -d ' ' -f2)" ]; then
		Log error -s "SWAPON Entry Missing - Fix This By Running ( $0 debug swap uninstall ) Then ( $0 debug swap install )"
		return 1
	fi

	if grep -q '^partition' /proc/swaps; then
		Log error -s "SWAP Partitions Not Supported - Please Use SWAP File"
		return 1
	fi

	# /proc/swaps excludes the header page. Allow up to 64KiB of page overhead
	# so a correctly sized 1GiB file does not trigger the minimum-size warning.
	swap_kb=$(awk '$2 == "file" {total += $3} END {print total + 0}' /proc/swaps)
	if [ "$swap_kb" -gt 0 ] && [ "$swap_kb" -lt 1048512 ]; then
		Log error -s "SWAP File Too Small (<1GB) - Please Fix Immediately!"
	fi

	# ensure firewall symlink & alias
	if [ -d "/opt/bin" ] && [ ! -L "/opt/bin/firewall" ]; then
		ln -s /jffs/scripts/firewall /opt/bin
	fi

	if ! grep -F "sh /jffs/scripts/firewall" /jffs/configs/profile.add; then
		echo "alias firewall=\"sh /jffs/scripts/firewall\" # Skynet" >> /jffs/configs/profile.add
	fi

	# enable jffs2_scripts & fw_enable_x
	if [ "$(nvram get jffs2_scripts)" != "1" ]; then
		nvram set jffs2_scripts=1
		nvram commit
		Log info -s "Custom JFFS Scripts Enabled - Please Manually Reboot To Apply Changes"
	fi

	if [ "$(nvram get fw_enable_x)" != "1" ]; then
		nvram set fw_enable_x=1
		nvram commit
		restartfirewall="1"
	fi

	case "$(nvram get fw_log_x)" in
		drop|both) 
		;;
		*) 
			nvram set fw_log_x=drop
			nvram commit
			restartfirewall=1
		;;
	esac

	if nvram get wan0_ipaddr | Is_PrivateIP; then
		Log error -s "Private WAN IP Detected $(nvram get wan0_ipaddr) - Please Put Your Modem In Bridge Mode / Disable CG-NAT"
	fi

	# Set default log size if not set
	if [ -z "$logsize" ]; then
		logsize="10"
	fi
	if [ -z "$iotlogging" ]; then
		iotlogging="enabled"
	fi
}

#######################
#- Network Transfers -#
#######################

# shellcheck disable=SC2120 # Retry arguments are available through debug run.
Check_Connection() {
	# Usage:
	#   Check_Connection              # 1 attempt
	#   Check_Connection 5            # 5 attempts, 3s apart
	#   Check_Connection 5 10         # 5 attempts, 10s apart

	connectionretries="${1:-1}"
	connectiondelay="${2:-3}"
	[ "$connectionretries" -lt 1 ] && connectionretries=1
	[ "$connectiondelay" -lt 1 ] && connectiondelay=1

	connectionattempt=1
	while [ "$connectionattempt" -le "$connectionretries" ]; do
		# Read the numeric gateway IP from the routing table.
		connectiongateway="$(route -n | awk '$1=="0.0.0.0"{print $2; exit}')"

		# Test the gateway with a one-second timeout when available.
		if [ -n "$connectiongateway" ] && ping -c1 -W1 "$connectiongateway" >/dev/null 2>&1; then
			return 0
		fi

		# Test a public IPv4 address with a one-second timeout.
		if ping -c1 -W1 1.1.1.1 >/dev/null 2>&1; then
			return 0
		fi

		# Fall back to an ARP probe on the WAN interface.
		if [ -n "$connectiongateway" ] && arping -c1 -w1 -I "$iface" "$connectiongateway" >/dev/null 2>&1; then
			return 0
		fi

		# Delay only when another attempt remains.
		if [ "$connectionattempt" -lt "$connectionretries" ]; then
			sleep "$connectiondelay"
		fi

		connectionattempt=$((connectionattempt + 1))
	done

	# Report one concise error after every retry has failed.
	if [ -z "$connectiongateway" ]; then
		Log error -s "Connection Error Detected - Unable To Determine Gateway Or Reach Public IP"
	else
		Log error -s "Connection Error Detected - Unable To Reach Gateway ($connectiongateway) Or Public IP"
	fi

	return 1
}

Require_Connection() {
	Check_Connection || { echo; exit 1; }
}

Curl_Fetch() {
	# Curl's standard retry policy covers timeouts and transient HTTP responses.
	# Do not retry every error: permanent HTTP failures such as GitHub's rate-limit
	# 403 must return immediately so callers can retain their validated data.
	# Keep stdout (including country HTTP status codes) separate from diagnostics.
	# Capture stderr per invocation so parallel downloads cannot mix their errors.
	if curlerror="$(curl -fsSL --proto '=http,https' --proto-redir '=http,https' \
		--retry 3 --connect-timeout 5 --max-time 60 --retry-delay 1 "$@" 2>&1 1>&3)" 3>&1; then
		return 0
	fi
	# Only the last retry error is useful; avoid repeating the whole retry log.
	curlerror="${curlerror##*
}"
	for curlsource do :; done
	Log error -s "Download Failed ($curlsource) - ${curlerror:-Check Connection Or URL}"
	return 1
}

Curl_Lookup() {
	curl -fsSL --retry 1 --connect-timeout 2 --max-time 6 --retry-delay 1 "$@"
}

Start_Background_Jobs() {
	backgroundpids=""
	backgroundjobs="0"
}

Wait_Background_Job_Slot() {
	# Keep the configured number of workers busy without waiting for an entire
	# fixed batch when only one job is slow. Capture $! before running any command.
	backgroundpid="$!"
	backgroundlimit="${1:-4}"
	backgroundpids="${backgroundpids:+$backgroundpids }$backgroundpid"
	backgroundjobs=$((backgroundjobs + 1))
	while [ "$backgroundjobs" -ge "$backgroundlimit" ]; do
		backgroundrunning=""
		backgroundjobs="0"
		for backgroundpid in $backgroundpids; do
			if kill -0 "$backgroundpid" 2>/dev/null; then
				backgroundrunning="${backgroundrunning:+$backgroundrunning }$backgroundpid"
				backgroundjobs=$((backgroundjobs + 1))
			else
				wait "$backgroundpid" 2>/dev/null
			fi
		done
		backgroundpids="$backgroundrunning"
		if [ "$backgroundjobs" -ge "$backgroundlimit" ]; then
			usleep 100000 2>/dev/null || sleep 1
		fi
	done
}

Wait_Background_Jobs() {
	for backgroundpid in $backgroundpids; do
		wait "$backgroundpid" 2>/dev/null
	done
	Start_Background_Jobs
}

##################
#- Threat Feeds -#
##################

Build_Threat_Feed_Manifest() {
	# Resolve every filter URL before applying exclusions. Collision suffixes are
	# therefore stable when a source is disabled and later re-enabled.
	awk -v excluded="$3" -v previous="$4" '
		BEGIN {
			OFS = "\t"
			split(excluded, values, " ")
			for (i in values) skip[tolower(values[i])] = 1
			if (previous != "") {
				while ((readstatus = getline line < previous) > 0) {
					split(line, old, "\t")
					previous_name[old[2]] = old[1]
					used_name[tolower(old[1])] = 1
				}
				close(previous)
				if (readstatus < 0) exit 1
			}
		}
		{
			sub(/\r$/, "")
			if ($0 == "" || $0 ~ /^[[:space:]]*#/) next
			if (NF != 1) { invalid = 1; next }
			url = $1
			if (url !~ /^https?:\/\//) { invalid = 1; next }
			if (seen_url[url]++) next

			clean_url = url
			sub(/[?#].*$/, "", clean_url)
			count = split(clean_url, parts, "/")
			name = parts[count]
			gsub(/[^A-Za-z0-9._-]/, "_", name)
			# Hidden names are omitted by the consolidation glob and overlap internal
			# cache files; countries and rules hold authoritative component data. Keep room
			# for collision suffixes and per-process temporary extensions.
			if (name == "" || name ~ /^\./ || tolower(name) ~ /^(countries|rules)$/) { invalid = 1; next }
			if (length(name) > 120) name = substr(name, 1, 120)

			raw_name = name
			name = raw_name
			suffix = 0
			# A natural basename such as foo.1 can collide with the suffix generated
			# for a preceding duplicate foo. Test every final case-folded name so all
			# cache, result and status paths remain unique.
			if (url in previous_name) name = previous_name[url]
			else while (tolower(name) in used_name) name = raw_name "." ++suffix
			used_name[tolower(name)] = 1

			state = (tolower(name) in skip) ? "excluded" : "enabled"
			print name, url, state
		}
		END { if (invalid) exit 1 }
	' "$1" > "$2"
}

Validate_Managed_Feed_Selection() {
	# Membership is authoritative; cache bindings and source health may be absent.
	# Names remain stable across removals, disabling and template replacements.
	awk -F '\t' '
		NF != 3 || $1 !~ /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/ || length($1) > 128 ||
		tolower($1) ~ /^(countries|rules)$/ || $2 !~ /^https?:\/\/[^\/[:space:]]+/ || $2 ~ /[[:space:]]/ ||
		$3 !~ /^(enabled|excluded)$/ { invalid = 1; next }
		{ if (names[tolower($1)]++ || urls[$2]++) invalid = 1; if ($3 == "enabled") enabled++ }
		END { exit invalid || !NR || !enabled }' "$1"
}

Read_Managed_Feed_Selection() {
	if [ -f "${skynetloc}/lists/.selection" ]; then
		Validate_Managed_Feed_Selection "${skynetloc}/lists/.selection" \
			&& cp -f "${skynetloc}/lists/.selection" "$1"
		return "$?"
	fi
	[ -s "${skynetloc}/lists/.sources" ] || return 3
	# Recover all known sources, including disabled ones, without a network call.
	awk -F '\t' -v OFS='\t' -v excluded="$excludelists" '
		BEGIN { split(excluded, values, " "); for (i in values) skip[tolower(values[i])] = 1 }
		{ print $1, $2, (tolower($1) in skip) ? "excluded" : "enabled" }
	' "${skynetloc}/lists/.sources" > "$1" && Validate_Managed_Feed_Selection "$1"
}

Publish_Managed_Feed_Selection() {
	[ "$feedselectionchanged" = "1" ] || return 0
	feedselectiontmp="${skynetloc}/lists/.selection.tmp.$$"
	if cp -f "$feedselectioncandidate" "$feedselectiontmp" && chmod 600 "$feedselectiontmp" \
		&& mv -f "$feedselectiontmp" "${skynetloc}/lists/.selection"; then
		feedselectionpublished="1"
		return 0
	fi
	rm -f "$feedselectiontmp"
	return 1
}

Restore_Managed_Feed_Selection() {
	[ "$feedselectionchanged" = "1" ] || return 0
	feedrestorestatus="0"
	for feedrestorefile in selection manifest sources; do
		[ "$feedrestorefile" != "selection" ] || [ "$feedselectionpublished" = "1" ] || continue
		feedrestoretarget="${skynetloc}/lists/.$feedrestorefile"
		feedrestorebackup="$TMP_DIR/feed-previous.$feedrestorefile"
		if [ -f "$feedrestorebackup" ]; then
			cp -f "$feedrestorebackup" "${feedrestoretarget}.tmp.$$" \
				&& mv -f "${feedrestoretarget}.tmp.$$" "$feedrestoretarget" || feedrestorestatus="1"
		else
			rm -f "$feedrestoretarget" || feedrestorestatus="1"
		fi
	done
	if [ "$feedrestorestatus" = "0" ]; then
		# Only names absent before the request can be new orphan caches. Never
		# delete a pre-existing file or prune against a partially restored manifest.
		if [ ! -r "$feednewcachelist" ]; then return 1; fi
		while IFS= read -r feednewcachename; do
			case "$feednewcachename" in ""|.*|*[!A-Za-z0-9._-]*) feedrestorestatus="1"; break ;; esac
			rm -f "${skynetloc}/lists/$feednewcachename" || feedrestorestatus="1"
		done < "$feednewcachelist"
	fi
	if [ "$feedrestorestatus" = "0" ]; then
		feedselectionpublished="0"
		feedselectiontransactionactive="0"
		unset "feedrollbackpreserve"
	fi
	return "$feedrestorestatus"
}

Prune_Threat_Feed_Caches() {
	# Validate the complete binding manifest before selecting obsolete files.
	# An unreadable or malformed manifest must never look like an empty cache.
	feedcachecandidates="$TMP_DIR/feed-cache-candidates.$$"
	feedcacheunused="$TMP_DIR/feed-cache-unused.$$"
	printf '%s\n' "${skynetloc}/lists/"* > "$feedcachecandidates" || return 1
	if ! awk -v manifest="${skynetloc}/lists/.manifest" '
		BEGIN {
			while ((status = getline line < manifest) > 0) {
				if (split(line, fields, " ") != 2 || fields[1] !~ /^https?:\/\// ||
					fields[2] !~ /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/) exit 1
				keep[fields[2]] = 1; entries++
			}
			close(manifest)
			if (status < 0 || !entries) exit 1
		}
		{ name = $0; sub(/.*\//, "", name); if (!(name in keep)) print }
	' "$feedcachecandidates" > "$feedcacheunused"; then
		rm -f "$feedcachecandidates" "$feedcacheunused"
		return 1
	fi
	feedcachestatus="0"
	while IFS= read -r feedcachefile; do
		[ ! -f "$feedcachefile" ] || rm -f "$feedcachefile" || feedcachestatus="1"
	done < "$feedcacheunused"
	rm -f "$feedcachecandidates" "$feedcacheunused"
	return "$feedcachestatus"
}

Validate_Threat_Feed_Selection() {
	# Resolve exclusions against the final, collision-safe filenames. Validate the
	# complete request before publishing the source list or starting downloads.
	awk -F '\t' -v excluded="$2" '
		BEGIN {
			split(excluded, values, " ")
			for (i in values) requested[tolower(values[i])] = values[i]
		}
		{ available[tolower($1)] = 1 }
		END {
			for (name in requested) {
				if (name in available) continue
				missing = missing (missing == "" ? "" : " ") requested[name]
			}
			if (missing != "") {
				print missing
				exit 1
			}
		}' "$1"
}

Restore_Threat_Feed_Selection() {
	# The source hostnames are whitelisted before downloads. Restore the previous
	# shared list if the update later fails so the saved selection remains active.
	[ "$feedfilterpublished" = "1" ] || return 0
	if [ "$feedfilterhadold" = "1" ] && [ -s "$feedfilterbackup" ]; then
		cp -f "$feedfilterbackup" /jffs/addons/shared-whitelists/shared-Skynet-whitelist || return 1
	else
		rm -f /jffs/addons/shared-whitelists/shared-Skynet-whitelist
	fi
	Whitelist_Shared >/dev/null 2>&1
}

Format_Threat_Feed_Time() {
	case "$1" in
		""|0|*[!0-9]*) printf '%s\n' "Never" ;;
		*) date -d "@$1" '+%d/%m/%Y %I:%M:%S %p' 2>/dev/null || printf '%s\n' "$1" ;;
	esac
}

Print_Threat_Feed_Status() {
	feedstatusfile="${skynetloc}/lists/.sources"
	echo "[i] Malware List Schedule - $banmalwareupdate (Hour: ${banmalwarehour:-auto}, Minute: 25)"
	echo "[i] Last Successful Update - $(Format_Threat_Feed_Time "$banmalwarelastupdated")"
	if [ -n "$customlisturl" ]; then
		echo "[i] Filter List - $customlisturl"
	else
		echo "[i] Filter List - Skynet Default"
	fi
	if [ ! -s "$feedstatusfile" ]; then
		echo "[i] Source Details - Available After The Next Malware Update"
		return 0
	fi
	awk -F '\t' '
		$4 == "current" { current++ }
		$4 == "cached" { cached++ }
		$4 == "failed" { failed++ }
		$4 == "excluded" { excluded++ }
		END {
			printf "[i] Sources - %d Total / %d Current / %d Cached / %d Failed / %d Excluded\n",
				NR, current + 0, cached + 0, failed + 0, excluded + 0
		}' "$feedstatusfile"
}

Build_Threat_Feed_Action_Summary() {
	awk -F '\t' '
		$3 == "enabled" && $4 == "current" {current++}
		$3 == "enabled" && $4 == "cached" {cached++}
		$3 == "excluded" || $4 == "excluded" {excluded++}
		END {
			if (!current && !cached) exit 1
			printf "%d source%s: %d current", current + cached, current + cached == 1 ? "" : "s", current + 0
			if (cached) printf ", %d cached", cached
			if (excluded) printf ", %d excluded", excluded
		}
	' "${skynetloc}/lists/.sources"
}

Print_Threat_Feed_Sources() {
	feedstatusfile="${skynetloc}/lists/.sources"
	if [ ! -s "$feedstatusfile" ]; then
		echo "[i] Source Details Available After The Next Malware Update"
		return 0
	fi
	printf '%-34s | %-9s | %-9s | %-22s | %-22s\n' "Source" "Entries" "State" "Last Success" "Content Changed"
	printf '%-34s-+-%-9s-+-%-9s-+-%-22s-+-%-22s\n' "----------------------------------" "---------" "---------" "----------------------" "----------------------"
	feedtab="$(printf '\t')"
	while IFS="$feedtab" read -r feedname feedurl feedenabled feedstate feedentries feedchecked feedsuccess feedhash feedchanged _feedapplied; do
		printf '%-34s | %-9s | %-9s | %-22s | %-22s\n' "$feedname" "$feedentries" "$feedstate" \
			"$(Format_Threat_Feed_Time "$feedsuccess")" "$(Format_Threat_Feed_Time "$feedchanged")"
		printf '  %s\n' "$feedurl"
	done < "$feedstatusfile"
}

Write_Threat_Feed_Result() {
	# A result becomes a worker completion record only after the complete write.
	feedresultstage="${1}.tmp"
	if [ -L "$feedresultstage" ] || { [ -e "$feedresultstage" ] && [ ! -f "$feedresultstage" ]; }; then
		rm -f "$feedresultstage"
		return 1
	fi
	if printf '%s\t%s\t%s\n' "$2" "$3" "$4" > "$feedresultstage" \
		&& mv -f "$feedresultstage" "$1"; then return 0; fi
	rm -f "$feedresultstage"
	return 1
}

Read_Threat_Feed_Result() {
	# Require one complete TSV record. Parse tabs explicitly because IFS read
	# collapses empty fields, which could otherwise hide a truncated timestamp.
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	{
		IFS= read -r feedresultrow || return 1
		feedresulttail=""
		IFS= read -r feedresulttail && return 1
		[ -z "$feedresulttail" ] || return 1
	} < "$1" || return 1
	case "$feedresultrow" in *"$feedtab"*"$feedtab"*) ;; *) return 1 ;; esac
	feedstate="${feedresultrow%%"$feedtab"*}"
	feedresultrow="${feedresultrow#*"$feedtab"}"
	feedresultchecked="${feedresultrow%%"$feedtab"*}"
	feedresultsuccess="${feedresultrow#*"$feedtab"}"
	case "$feedstate" in current|downloaded|cached|failed) ;; *) return 1 ;; esac
	case "$feedresultchecked" in ""|*[!0-9]*) return 1 ;; esac
	case "$feedresultsuccess" in ""|*[!0-9]*) return 1 ;; esac
	unset "feedresultrow" "feedresulttail"
}

Publish_Threat_Feed_Status() {
	# Merge the requested source selection, background-job results and parser
	# counts into one complete status snapshot, then publish it atomically. The
	# Tab-separated contract is name, URL, enabled state, result state, usable
	# entries, last check, last successful check, content hash and content-change
	# epoch, followed by the last applied policy signature. The signature covers
	# parser version, enabled membership, content hashes and persisted malware
	# entries; removing policy invalidates it without another persistent file.
	feedmanifest="$1"
	feedcounts="$2"
	feedstatusfile="${skynetloc}/lists/.sources"
	feedstatustmp="${feedstatusfile}.tmp.$$"
	feedtab="$(printf '\t')"
	feedoldfile="/dev/null"
	[ ! -s "$feedstatusfile" ] || feedoldfile="$feedstatusfile"
	# Join metadata once. A non-empty hash placeholder preserves TSV positions
	# through shell read, which otherwise collapses adjacent whitespace fields.
	if ! feedstatusdata="$(awk -F '\t' '
		FILENAME == ARGV[1] { if (!($1 in counts)) counts[$1] = $2; next }
		FILENAME == ARGV[2] { key = $1 SUBSEP $2; if (NF == 10 && !(key in previous)) previous[key] = $0; next }
		{
			if (NF != 3 || $1 == "" || $2 == "" || $3 !~ /^(enabled|excluded)$/) { invalid = 1; next }
			key = $1 SUBSEP $2; split(previous[key], old, "\t")
			printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $1, $2, $3,
				counts[$1] == "" ? 0 : counts[$1], old[6] == "" ? 0 : old[6],
				old[7] == "" ? 0 : old[7], old[8] == "" ? "-" : old[8], old[9] == "" ? 0 : old[9], old[10] == "" ? "-" : old[10]
			entries++
		}
		END { if (invalid || !entries) exit 1 }
	' "$feedcounts" "$feedoldfile" "$feedmanifest")"; then
		unset "feedstatusdata"
		return 1
	fi
	# Buffer compact metadata to avoid repeated USB appends. Feed content stays on disk.
	if ! feedstatusoutput="$(while IFS="$feedtab" read -r feedname feedurl feedenabled feedentries feedpublishchecked feedsuccess feedoldhash feedoldchanged feedapplied; do
		feedpublishstate="excluded"
		if [ "$feedenabled" = "enabled" ]; then
			feedresult="$TMP_DIR/feed.${feedname}.result"
			Read_Threat_Feed_Result "$feedresult" || return 1
			[ "$feedstate" != "downloaded" ] || return 1
			feedpublishstate="$feedstate"
			feedpublishchecked="$feedresultchecked"
			feedsuccess="$feedresultsuccess"
		fi
		case "$feedentries" in ""|*[!0-9]*) feedentries="0" ;; esac
		case "$feedpublishchecked" in ""|*[!0-9]*) feedpublishchecked="0" ;; esac
		case "$feedsuccess" in ""|*[!0-9]*) feedsuccess="0" ;; esac
		feedhash=""
		if [ -e "${skynetloc}/lists/$feedname" ]; then
			feedhash="$(SHA256_Hash "${skynetloc}/lists/$feedname")" \
				|| return 1
			feedhash="${feedhash%% *}"
		fi
		feedchanged="$feedoldchanged"
		if [ -n "$feedhash" ] && [ "$feedhash" != "$feedoldhash" ]; then
			feedchanged="$(date -r "${skynetloc}/lists/$feedname" +%s 2>/dev/null || printf '%s' "$feedpublishchecked")"
		elif [ -z "$feedhash" ]; then
			feedchanged="0"
		fi
		case "$feedchanged" in ""|*[!0-9]*) feedchanged="0" ;; esac
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"$feedname" "$feedurl" "$feedenabled" "$feedpublishstate" "$feedentries" "$feedpublishchecked" "$feedsuccess" "$feedhash" "$feedchanged" "$feedapplied" || return 1
	done <<EOF
$feedstatusdata
EOF
	)"; then
		unset "feedstatusdata" "feedstatusoutput"
		return 1
	fi
	unset "feedstatusdata"
	if [ -L "$feedstatustmp" ] || { [ -e "$feedstatustmp" ] && [ ! -f "$feedstatustmp" ]; }; then
		unset "feedstatusoutput"
		rm -f "$feedstatustmp"
		return 1
	fi
	if printf '%s\n' "$feedstatusoutput" > "$feedstatustmp" \
		&& mv -f "$feedstatustmp" "$feedstatusfile"; then
		unset "feedstatusoutput"
		return 0
	fi
	unset "feedstatusoutput"
	rm -f "$feedstatustmp"
	return 1
}

Join_Threat_Feed_Metadata() {
	# Join URL ownership and previous status once per update. Explicit zero/hash
	# placeholders preserve column positions when BusyBox read consumes TSV.
	feedbindingfile="/dev/null"
	feedpreviousfile="/dev/null"
	[ ! -s "${skynetloc}/lists/.manifest" ] || feedbindingfile="${skynetloc}/lists/.manifest"
	[ ! -s "${skynetloc}/lists/.sources" ] || feedpreviousfile="${skynetloc}/lists/.sources"
	awk -F '\t' '
		FILENAME==ARGV[1] { split($0,binding," "); bound[binding[2],binding[1]]=1; next }
		FILENAME==ARGV[2] { if (NF==10) previous[$1,$2]=$0; next }
		{
			if (NF!=3 || $1=="" || $2=="" || $3 !~ /^(enabled|excluded)$/) { invalid=1; next }
			split(previous[$1,$2],old,"\t")
			printf "%s\t%d\t%.0f\t%.0f\t%s\t%.0f\n",$0,bound[$1,$2]+0,
				old[7]+0,old[5]+0,old[8]=="" ? "-" : old[8],old[9]+0
		}
		END { if (invalid) exit 1 }
	' "$feedbindingfile" "$feedpreviousfile" "$1" > "$2"
}

Join_Threat_Feed_Counts() {
	# Append the parser count to each prepared source row, retaining source order.
	awk -F '\t' '
		FILENAME==ARGV[1] { if (NF!=2 || $2 !~ /^[0-9]+$/) invalid=1; count[$1]=$2; next }
		{ print $0 "\t" (count[$1]+0) }
		END { if (invalid) exit 1 }
	' "$1" "$2" > "$3"
}

Build_Threat_Feed_Signature() {
	# P2 identifies the public-address parser contract. Bump it whenever accepted
	# addresses or de-duplication semantics change. Packet counters are excluded.
	feedpolicyinput="$TMP_DIR/feed-policy-input"
	printf 'P2\n' > "$feedpolicyinput" || return 1
	awk -F '\t' '
		$3=="enabled" {
			if (length($4)!=64 || $4 ~ /[^0-9a-f]/) { invalid=1; next }
			print $1 "\t" $2 "\t" $4; enabled++
		}
		END { if (invalid || !enabled) exit 1 }
	' "$1" >> "$feedpolicyinput" || return 1
	awk '
		$1=="add" && ($2=="Skynet-Blacklist" || $2=="Skynet-BlockedRanges") {
			start=index($0,"comment \"BanMalware: ")
			if (start) {reason=substr($0,start+9); sub(/".*/,"",reason); print $2 "\t" $3 "\t" reason}
		}
	' "$skynetipset" >> "$feedpolicyinput" || return 1
	feedpolicyhash="$(SHA256_Hash "$feedpolicyinput")" || return 1
	printf '%s\n' "${feedpolicyhash%% *}"
}

Reuse_Threat_Feed_Policy() {
	# Missing, incompatible or changed metadata always takes the full parser path.
	# Caches must still match their URL and validated bytes, including exclusions.
	[ ! -e "$DURABLE_PENDING" ] || return 1
	feedprevioussignature="$(awk -F '\t' '
		length($10)!=64 || $10 ~ /[^0-9a-f]/ {invalid=1}
		NR==1 {signature=$10}
		$10!=signature {invalid=1}
		END {if (invalid || !NR) exit 1; print signature}
	' "${skynetloc}/lists/.sources" 2>/dev/null)" || return 1
	feedpolicyrows="$TMP_DIR/feed-policy-rows"
	true > "$feedpolicyrows" && true > "$feedcounts" || return 1
	while IFS="$feedtab" read -r list url selection feedbound _feedoldsuccess feedoldcount feedoldhash _feedoldchanged; do
		[ "$feedbound" = "1" ] && [ "$feedoldcount" -gt 0 ] || return 1
		feedpolicycache="${skynetloc}/lists/$list"
		if [ "$selection" = "enabled" ]; then
			Read_Threat_Feed_Result "$TMP_DIR/feed.${list}.result" || return 1
			case "$feedstate" in
				downloaded) feedpolicycache="${skynetloc}/lists/${list}.tmp.$$" ;;
				current|cached) ;;
				*) return 1 ;;
			esac
		fi
		[ -s "$feedpolicycache" ] || return 1
		feedcachehash="$(SHA256_Hash "$feedpolicycache")" || return 1
		[ "${feedcachehash%% *}" = "$feedoldhash" ] || return 1
		printf '%s\t%s\n' "$list" "$feedoldcount" >> "$feedcounts" || return 1
		printf '%s\t%s\t%s\t%s\n' "$list" "$url" "$selection" "$feedoldhash" >> "$feedpolicyrows" || return 1
	done < "$feedmetadata"
	feedcandidatesignature="$(Build_Threat_Feed_Signature "$feedpolicyrows")" || return 1
	[ "$feedcandidatesignature" = "$feedprevioussignature" ] || return 1
	# Identical successful responses can replace caches without recompilation.
	while IFS="$feedtab" read -r list _feedurl selection; do
		[ "$selection" = "enabled" ] || continue
		Read_Threat_Feed_Result "$TMP_DIR/feed.${list}.result" || return 1
		if [ "$feedstate" = "downloaded" ]; then
			mv -f "${skynetloc}/lists/${list}.tmp.$$" "${skynetloc}/lists/$list" \
				&& Write_Threat_Feed_Result "$TMP_DIR/feed.${list}.result" current "$feedresultchecked" "$feedresultsuccess" || return 1
		fi
	done < "$feedmanifest"
	return 0
}

Publish_Threat_Feed_Signature() {
	# Publish only after the firewall, saved selection and configuration commit.
	# Failure leaves an older signature and therefore forces a future rebuild.
	feedpolicyrows="$TMP_DIR/feed-policy-rows"
	awk -F '\t' '$3=="enabled" && $4 !~ /^(current|cached)$/ {invalid=1} {print $1 "\t" $2 "\t" $3 "\t" $8} END {if (invalid) exit 1}' \
		"${skynetloc}/lists/.sources" > "$feedpolicyrows" || return 1
	feedappliedsignature="$(Build_Threat_Feed_Signature "$feedpolicyrows")" || return 1
	feedstatustmp="${skynetloc}/lists/.sources.tmp.$$"
	awk -F '\t' -v OFS='\t' -v signature="$feedappliedsignature" 'NF<9 {exit 1} {$10=signature; print}' \
		"${skynetloc}/lists/.sources" > "$feedstatustmp" || return 1
	if cmp -s "$feedstatustmp" "${skynetloc}/lists/.sources"; then rm -f "$feedstatustmp"; return "$?"; fi
	mv -f "$feedstatustmp" "${skynetloc}/lists/.sources"
}

Build_Malware_Restore() {
	# Parse every retained source once. Counts remain per source while duplicate
	# addresses are emitted only once across the enabled source set.
	malwareparsemanifest="$1"
	malwareparseoutput="$2"
	malwareparsecounts="$3"
	malwareparsereused="${4:-/dev/null}"
	set -- "$TMP_DIR/feed-files/"*
	[ -e "$1" ] || set -- /dev/null
	awk -v manifest="$malwareparsemanifest" -v counts="$malwareparsecounts" -v reused="$malwareparsereused" '
		BEGIN {
			printf "%s", "" > counts
			while ((readstatus = getline line < manifest) > 0) {
				split(line, fields, "\t")
				enabled[fields[1]] = fields[3]
			}
			close(manifest)
			if (readstatus < 0) exit 1
			while ((readstatus = getline line < reused) > 0) {
				split(line,fields,"\t")
				if (enabled[fields[1]]=="excluded") source_count[fields[1]]=fields[2]+0
			}
			close(reused)
			if (readstatus < 0) exit 1
			reserve(ipv4(0,0,0,0), ipv4(0,255,255,255))
			reserve(ipv4(10,0,0,0), ipv4(10,255,255,255))
			reserve(ipv4(100,64,0,0), ipv4(100,127,255,255))
			reserve(ipv4(127,0,0,0), ipv4(127,255,255,255))
			reserve(ipv4(169,254,0,0), ipv4(169,254,255,255))
			reserve(ipv4(172,16,0,0), ipv4(172,31,255,255))
			reserve(ipv4(192,0,0,0), ipv4(192,0,0,255))
			reserve(ipv4(192,0,2,0), ipv4(192,0,2,255))
			reserve(ipv4(192,168,0,0), ipv4(192,168,255,255))
			reserve(ipv4(198,18,0,0), ipv4(198,19,255,255))
			reserve(ipv4(198,51,100,0), ipv4(198,51,100,255))
			reserve(ipv4(203,0,113,0), ipv4(203,0,113,255))
			reserve(ipv4(224,0,0,0), ipv4(255,255,255,255))
		}
		function ipv4(a, b, c, d) { return (((a * 256) + b) * 256 + c) * 256 + d }
		function reserve(start, end) { blocked_start[++blocked_count] = start; blocked_end[blocked_count] = end }
		function usable(value, part_count, prefix, octet_count, first, second, third, fourth, block, start, end, checkidx) {
			part_count = split(value, address_parts, "/")
			if (part_count > 2) return ""
			prefix = part_count == 2 ? address_parts[2] : 32
			if (prefix !~ /^[0-9]+$/ || prefix < 1 || prefix > 32) return ""
			octet_count = split(address_parts[1], octets, ".")
			if (octet_count != 4) return ""
			for (i = 1; i <= 4; i++) {
				if (octets[i] !~ /^[0-9]+$/ || octets[i] < 0 || octets[i] > 255) return ""
			}
			first = octets[1] + 0
			second = octets[2] + 0
			third = octets[3] + 0
			fourth = octets[4] + 0
			if (first == 0 || first == 10 || first == 127 || first >= 224) return ""
			if (first == 100 && second >= 64 && second <= 127) return ""
			if (first == 169 && second == 254) return ""
			if (first == 172 && second >= 16 && second <= 31) return ""
			if (first == 192 && second == 168) return ""
			if (first == 192 && second == 0 && (third == 0 || third == 2)) return ""
			if (first == 198 && (second == 18 || second == 19)) return ""
			if (first == 198 && second == 51 && third == 100) return ""
			if (first == 203 && second == 0 && third == 113) return ""
			if (prefix == 32) return sprintf("%d.%d.%d.%d", first, second, third, fourth)
			# CIDR host bits are normalized before de-duplication. Check the whole
			# interval, not only its first address, against non-public networks.
			block = 2 ^ (32 - prefix)
			start = int(ipv4(first, second, third, fourth) / block) * block
			end = start + block - 1
			for (checkidx = 1; checkidx <= blocked_count; checkidx++)
				if (start <= blocked_end[checkidx] && end >= blocked_start[checkidx]) return ""
			first = int(start / 16777216); start -= first * 16777216
			second = int(start / 65536); start -= second * 65536
			third = int(start / 256); fourth = start - third * 256
			return sprintf("%d.%d.%d.%d/%d", first, second, third, fourth, prefix)
		}
		FNR == 1 {
			source = FILENAME
			sub(".*/", "", source)
			# Only per-source counts need this map; cross-source ownership uses
			# global_seen. Reuse the memory when moving to the next source.
			for (value in source_seen) delete source_seen[value]
		}
		{
			value = usable($1)
			if (value == "") next
			if (value in source_seen) next
			source_seen[value] = 1
			source_count[source]++
			if (enabled[source] != "enabled" || global_seen[value]++) next
			valid_entries++
			if (value !~ /\// || value ~ /\/32$/)
				print "add Skynet-Blacklist " value " comment \"BanMalware: " source "\""
			else
				print "add Skynet-BlockedRanges " value " comment \"BanMalware: " source "\""
		}
		END {
			for (source in enabled) print source "\t" (source_count[source] + 0) > counts
			if (close(counts) || valid_entries == 0) exit 1
		}' "$@" > "$malwareparseoutput"
}

Extract_IPList() {
	# Keep only complete IPv4 or CIDR lines. The octet branches enforce 0-255
	# and the optional prefix branch enforces /0-/32.
	dos2unix < "$1" | grep -E '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(1?[0-9]|2?[0-9]|3?[0-2]))?)$' > "$2"
}

Normalize_Public_IPList() {
	# Canonicalise provider CIDRs and reject any network that overlaps private,
	# reserved or non-routable IPv4 space. A /0 response is therefore never usable.
	# An optional IPv4/CIDR query selects covering networks for local feed search.
	# Import mode retains inline labels in the immutable membership file. Other
	# callers still receive plain addresses; comments never enter IPSet restore.
	awk -v query="$3" -v comments="${4:-}" '
		function ipv4(a, b, c, d) { return (((a * 256) + b) * 256 + c) * 256 + d }
		function reserve(start, end) { blocked_start[++blocked_count] = start; blocked_end[blocked_count] = end }
		BEGIN {
			if (query!="") {
				split(query,target,"/"); split(target[1],part,".")
				queryblock=2 ^ (32-(target[2]=="" ? 32 : target[2]))
				querystart=int(ipv4(part[1],part[2],part[3],part[4])/queryblock)*queryblock
				queryend=querystart+queryblock-1
			}
			reserve(ipv4(0,0,0,0), ipv4(0,255,255,255))
			reserve(ipv4(10,0,0,0), ipv4(10,255,255,255))
			reserve(ipv4(100,64,0,0), ipv4(100,127,255,255))
			reserve(ipv4(127,0,0,0), ipv4(127,255,255,255))
			reserve(ipv4(169,254,0,0), ipv4(169,254,255,255))
			reserve(ipv4(172,16,0,0), ipv4(172,31,255,255))
			reserve(ipv4(192,0,0,0), ipv4(192,0,0,255))
			reserve(ipv4(192,0,2,0), ipv4(192,0,2,255))
			reserve(ipv4(192,168,0,0), ipv4(192,168,255,255))
			reserve(ipv4(198,18,0,0), ipv4(198,19,255,255))
			reserve(ipv4(198,51,100,0), ipv4(198,51,100,255))
			reserve(ipv4(203,0,113,0), ipv4(203,0,113,255))
			reserve(ipv4(224,0,0,0), ipv4(255,255,255,255))
		}
		{
			label = ""
			if (comments == "import") {
				sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "")
				tail = $0; sub(/^[^ \t]+[ \t]*/, "", tail)
				if (tail != "" && substr(tail, 1, 1) != "#") next
				label = tail; sub(/^#[ \t]*/, "", label)
			}
			parts = split($1, address, "/"); octets = split(address[1], octet, ".")
			if (parts > 2 || octets != 4) next
			invalid=0
			for (i=1;i<=4;i++) if (octet[i] !~ /^[0-9]+$/ || octet[i]>255) invalid=1
			if (invalid) next
			prefix = parts == 2 ? address[2] : 32
			if (prefix !~ /^[0-9]+$/ || prefix < 1 || prefix > 32) next
			if (prefix == 32) {
				first = octet[1]+0; second = octet[2]+0; third = octet[3]+0; fourth = octet[4]+0
				if (first == 0 || first == 10 || first == 127 || first >= 224 ||
					(first == 100 && second >= 64 && second <= 127) || (first == 169 && second == 254) ||
					(first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168) ||
					(first == 192 && second == 0 && (third == 0 || third == 2)) ||
					(first == 198 && (second == 18 || second == 19)) ||
					(first == 198 && second == 51 && third == 100) || (first == 203 && second == 0 && third == 113)) next
				if (query != "") {
					value = ipv4(first, second, third, fourth)
					if (value > querystart || value < queryend) next
				}
			} else {
				value = ipv4(octet[1], octet[2], octet[3], octet[4])
				block = 2 ^ (32 - prefix); start = int(value / block) * block; end = start + block - 1
				if (query!="" && (start>querystart || end<queryend)) next
				blocked = 0
				for (i = 1; i <= blocked_count && blocked_start[i] <= end; i++) if (start <= blocked_end[i]) { blocked = 1; break }
				if (blocked) next
				first = int(start / 16777216); start -= first * 16777216
				second = int(start / 65536); start -= second * 65536
				third = int(start / 256); fourth = start - third * 256
			}
			result = sprintf("%d.%d.%d.%d", first, second, third, fourth)
			if (parts == 2 && (comments != "import" || prefix != 32)) result = result "/" prefix
			if (comments == "import" && (length(label) > 242 || label ~ /[[:cntrl:]]/)) exit 2
			# First occurrence wins, including an entry with no inline comment.
			if (!seen[result]++) print result (label == "" ? "" : " # " label)
		}
	' "$1" > "$2"
}

Search_Threat_Feed_Caches() {
	# Search only URL-bound local caches. Excluded sources are labelled, not
	# mistaken for active policy. No DNS, provider or historical lookups occur.
	case "$1" in ""|*[!0-9./]*) return 2 ;; esac
	printf '%s\n' "$1" | Is_IPRange || return 2
	sourcequeryip="$1"
	sourcequeryoutput="$2"
	sourcequeryselection="$TMP_DIR/source-query-selection"
	sourcequerymetadata="$TMP_DIR/source-query-metadata"
	sourcequerymatches="$TMP_DIR/source-query-matches"
	sourcequerychecked="0"
	sourcequerymissing="0"
	true > "$sourcequeryoutput" || return 1
	Read_Managed_Feed_Selection "$sourcequeryselection"
	sourcequerystatus="$?"
	[ "$sourcequerystatus" != "3" ] || return 0
	[ "$sourcequerystatus" = "0" ] || return 1
	Join_Threat_Feed_Metadata "$sourcequeryselection" "$sourcequerymetadata" || return 1
	while IFS="$(printf '\t')" read -r sourcename sourceurl sourceselection sourcebound _sourcesuccess _sourcecount _sourcehash _sourcechanged; do
		sourcequeryfile="${skynetloc}/lists/$sourcename"
		if [ "$sourcebound" != "1" ] || [ ! -s "$sourcequeryfile" ]; then
			sourcequerymissing="$((sourcequerymissing+1))"
			continue
		fi
		Normalize_Public_IPList "$sourcequeryfile" "$sourcequerymatches" "$sourcequeryip" || return 1
		sourcequerychecked="$((sourcequerychecked+1))"
		[ -s "$sourcequerymatches" ] || continue
		sourcequeryvalues="$(awk 'NF {printf "%s%s",sep,$0; sep=" "}' "$sourcequerymatches")" || return 1
		printf '%s\t%s\t%s\t%s\n' "$sourcename" "$sourceurl" "$sourceselection" "$sourcequeryvalues" >> "$sourcequeryoutput" || return 1
	done < "$sourcequerymetadata"
	rm -f "$sourcequeryselection" "$sourcequerymetadata" "$sourcequerymatches"
}

Generate_WebUI_Source_Matches() {
	printf "var SkynetSourceMatches = '" >> "$settingstmp" || return 1
	if [ -n "$webuisourcequery" ] && [ -f "$webuisourcequery" ]; then
		Escape_JS < "$webuisourcequery" >> "$settingstmp" || return 1
	fi
	printf "';\nvar SkynetSourceIP = '%s';\nvar SkynetSourceSummary = {checked:%s,missing:%s};\n" \
		"${sourcequeryip:-}" "${sourcequerychecked:-0}" "${sourcequerymissing:-0}" >> "$settingstmp"
}

Apply_WebUI_Source_Search() {
	settingsresult="error"
	if ! Check_Lock webui sources; then settingsresult="busy"; Publish_WebUI_Result; return 1; fi
	webuisourcequery="$TMP_DIR/source-query-output"
	Search_Threat_Feed_Caches "$(am_settings_get skynet_sourceip)" "$webuisourcequery"
	case "$?" in 0) settingsresult="success" ;; 2) settingsresult="validation" ;; *) settingsresult="error" ;; esac
	if [ "$settingsresult" != "success" ]; then webuisourcequery=""; fi
	Publish_WebUI_Result
}

Stats_Search_Malware() {
	[ "$#" -eq 4 ] || { echo "[*] Syntax: firewall stats search malware <IPv4/CIDR>"; return 2; }
	Check_Lock "$@" || return 1
	statsfeedmatches="$TMP_DIR/stats-feed-matches"
	Search_Threat_Feed_Caches "$4" "$statsfeedmatches" || return "$?"
	printf '%-32s | %-9s | %s\n' "Cached Source" "Selection" "Covering Networks"
	while IFS="$(printf '\t')" read -r statsfeedname statsfeedurl statsfeedselection statsfeedvalues; do
		printf '%-32s | %-9s | %s\n  %s\n' "$statsfeedname" "$statsfeedselection" "$statsfeedvalues" "$statsfeedurl"
	done < "$statsfeedmatches"
	[ -s "$statsfeedmatches" ] || echo "[i] No Matching Entries In The Available Source Caches"
	echo "[i] $sourcequerychecked Caches Checked / $sourcequerymissing Unavailable"
	echo "[i] Excluded Sources Are Not Active. Whitelists Take Precedence Over Bans."
	rm -f "$statsfeedmatches"
}

#- Logical Rule Registry -#

Refresh_Registered_ASN_Rules() {
	# Refresh every registered ASN into one staged registry and publish the
	# combined policy only when every source has fresh or validated cached data.
	asnrefreshmap="$TMP_DIR/rules-asn-refresh-map.$$"
	asnrefreshchanged="0"
	asnrefreshcached=""
	asnrefreshfailure=""
	asnrefreshwarnings="$TMP_DIR/rules-asn-refresh-warnings.$$"
	asnrefreshcandidate="${skynetrules}.tmp.$$"
	true > "$asnrefreshmap" && true > "$asnrefreshwarnings" || return 1
	mkdir -p "$rulesdatadir" || return 1
	if Time_Is_Ready; then asnrefreshnow="$(date +%s)"; else asnrefreshnow="0"; fi
	while IFS="$(printf '\t')" read -r _asnversion asnrefreshid asnrefreshtarget asnrefreshtype asnrefreshvalue \
		_asncomment asnrefreshstate _asncreated asnrefreshexpires _asnolddata; do
		[ "$asnrefreshtype:$asnrefreshstate" = "asn:enabled" ] || continue
		[ "$asnrefreshexpires" = "0" ] || { [ "$asnrefreshnow" -gt "0" ] && [ "$asnrefreshexpires" -gt "$asnrefreshnow" ]; } || continue
		asnrefreshraw="$TMP_DIR/asn-${asnrefreshvalue}.$$"
		asnrefreshvalidated="${asnrefreshraw}.validated"
		asnrefreshpublic="${asnrefreshraw}.public"
		asnrefreshreason=""
		if ! Curl_Fetch -o "$asnrefreshraw" "https://asn.ipinfo.app/api/text/list/$asnrefreshvalue"; then
			asnrefreshreason="Download Failed"
		elif [ ! -s "$asnrefreshraw" ]; then
			asnrefreshreason="Empty Response"
		elif ! Extract_IPList "$asnrefreshraw" "$asnrefreshvalidated" \
			|| ! Normalize_Public_IPList "$asnrefreshvalidated" "$asnrefreshpublic" \
			|| [ ! -s "$asnrefreshpublic" ]; then
			asnrefreshreason="No Usable Public IPv4 Entries"
		fi
		if [ -n "$asnrefreshreason" ]; then
			# Bind the fallback to this rule, then verify its content and digest.
			# Leave its registry reference untouched so a failed fetch cannot erase it.
			asnrefreshcachevalid="0"
			case "$_asnolddata" in
				"asn-${asnrefreshtarget}-${asnrefreshvalue}-"*.list)
					Validate_Compiled_Rule_Data asn "$_asnolddata" "$rulesdatadir/$_asnolddata" && asnrefreshcachevalid="1"
				;;
			esac
			if [ "$asnrefreshcachevalid" = "1" ]; then
				asnrefreshcached="${asnrefreshcached}${asnrefreshcached:+ }$asnrefreshvalue"
				printf '%s\t%s\t%s\n' "$asnrefreshtarget" "$asnrefreshvalue" "$asnrefreshreason" >> "$asnrefreshwarnings" || return 1
				echo "[!] $asnrefreshvalue - $asnrefreshreason - Cached Ranges Retained"
				continue
			fi
			asnrefreshfailure="$asnrefreshvalue: $asnrefreshreason - No Valid Cached Ranges"
			echo "[*] $asnrefreshfailure"
			rm -f "$TMP_DIR"/asn-*.$$* "$asnrefreshmap" "$asnrefreshcandidate"
			Prune_Unreferenced_Rule_Data
			return 1
		fi
		asnrefreshhash="$(SHA256_Hash "$asnrefreshpublic" 2>/dev/null)"
		[ -n "$asnrefreshhash" ] || { rm -f "$TMP_DIR"/asn-*.$$* "$asnrefreshmap"; Prune_Unreferenced_Rule_Data; return 1; }
		asnrefreshdata="asn-${asnrefreshtarget}-${asnrefreshvalue}-${asnrefreshhash}.list"
		asnrefreshtargetfile="$rulesdatadir/$asnrefreshdata"
		asnrefreshtmp="${asnrefreshtargetfile}.tmp.$$"
		if ! cp -f "$asnrefreshpublic" "$asnrefreshtmp" || ! chmod 600 "$asnrefreshtmp" \
			|| ! mv -f "$asnrefreshtmp" "$asnrefreshtargetfile"; then
			rm -f "$asnrefreshtmp" "$TMP_DIR"/asn-*.$$* "$asnrefreshmap" "$asnrefreshcandidate"
			Prune_Unreferenced_Rule_Data
			return 1
		fi
		printf '%s\t%s\n' "$asnrefreshid" "$asnrefreshdata" >> "$asnrefreshmap" \
			|| { Prune_Unreferenced_Rule_Data; return 1; }
	done < "$skynetrules"
	rm -f "$TMP_DIR"/asn-*.$$*
	[ -s "$asnrefreshmap" ] || { rm -f "$asnrefreshmap"; return 0; }
	awk -F '\t' -v map="$asnrefreshmap" '
		BEGIN { while ((getline < map) > 0) data[$1] = $2; close(map) }
		$1 == "R2" && $2 in data {$10 = data[$2]}
		{print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8 "\t" $9 "\t" $10}
	' "$skynetrules" > "$asnrefreshcandidate" \
		|| { rm -f "$asnrefreshmap" "$asnrefreshcandidate"; Prune_Unreferenced_Rule_Data; return 1; }
	rm -f "$asnrefreshmap"
	if cmp -s "$asnrefreshcandidate" "$skynetrules"; then rm -f "$asnrefreshcandidate"; return 0; fi
	if Apply_Rule_Registry_Candidate "$asnrefreshcandidate"; then asnrefreshchanged="1"; return 0; fi
	Prune_Unreferenced_Rule_Data
	return 1
}

Validate_Rule_Registry() {
	# R2 is the authoritative policy format. IPSet comments are deliberately not
	# part of the key, so overlapping logical rules remain independently removable.
	rulevalidatefile="$1"
	[ -f "$rulevalidatefile" ] || return 1
	rulevalidateaddresses="$TMP_DIR/registry-addresses.$$"
	rulevalidatedomains="$TMP_DIR/registry-domains.$$"
	rulevalidatenormalized="$TMP_DIR/registry-normalized.$$"
	: > "$rulevalidateaddresses" && : > "$rulevalidatedomains" || return 1
	# Structural checks collect typed values for the existing batch validators.
	# Canonical comparison rejects host bits and alternate spellings of a key.
	awk -F '\t' -v addresses="$rulevalidateaddresses" -v domains="$rulevalidatedomains" '
		NF != 10 || $1 != "R2" || $2 !~ /^r[0-9]+(-[0-9]+)?$/ \
			|| ($3 != "ban" && $3 != "whitelist") \
			|| ($4 != "ip" && $4 != "range" && $4 != "domain" && $4 != "asn" && $4 != "import") \
			|| $5 == "" || $6 !~ /^C/ || ($7 != "enabled" && $7 != "disabled") \
			|| $8 !~ /^[0-9]+$/ || $9 !~ /^[0-9]+$/ || $10 == "" { exit 1 }
		{
			if (seen_id[$2]++) exit 1
			if ($4 != "import") {
				key = $3 SUBSEP $4 SUBSEP tolower($5)
				if (seen_key[key]++) exit 1
			}
			if ($9 != 0 && ($3 != "ban" || ($4 != "ip" && $4 != "range" && $4 != "asn"))) exit 1
			if (($4 == "asn" || $4 == "import") && ($10 == "-" || $10 !~ /^[A-Za-z0-9._-]+$/)) exit 1
			if ($4 != "asn" && $4 != "import" && $10 != "-") exit 1
			if (length($6) > 243 || index($6, "\\") || index($6, "\"") || $6 ~ /[[:cntrl:]]/) exit 1
			if ($4 == "ip" && index($5, "/")) exit 1
			if ($4 == "range" && !index($5, "/")) exit 1
			if ($4 == "ip" || $4 == "range") print $5 > addresses
			else if ($4 == "domain") print $5 > domains
			else if ($4 == "asn" && $5 !~ /^AS[0-9]{1,6}$/) exit 1
			else if ($4 == "import" && $5 !~ /^[A-Za-z0-9._-]+$/) exit 1
		}
	' "$rulevalidatefile"
	rulevalidatestatus="$?"
	if [ "$rulevalidatestatus" = "0" ] && [ -s "$rulevalidateaddresses" ]; then
		Normalize_IPSet_Entries any < "$rulevalidateaddresses" > "$rulevalidatenormalized" \
			&& cmp -s "$rulevalidateaddresses" "$rulevalidatenormalized" || rulevalidatestatus="1"
	fi
	if [ "$rulevalidatestatus" = "0" ] && [ -s "$rulevalidatedomains" ]; then
		Normalize_Domain_Input canonical < "$rulevalidatedomains" > "$rulevalidatenormalized" \
			&& cmp -s "$rulevalidatedomains" "$rulevalidatenormalized" || rulevalidatestatus="1"
	fi
	rm -f "$rulevalidateaddresses" "$rulevalidatedomains" "$rulevalidatenormalized"
	return "$rulevalidatestatus"
}

New_Rule_ID() {
	# The checksum keeps IDs compact on BusyBox. The numeric suffix resolves the
	# unlikely collision and is retained permanently once the row is published.
	ruleidsource="$1|$2|$3|$4|$$"
	ruleidbase="$(printf '%s\n' "$ruleidsource" | SHA256_Hash | awk '{print substr($1, 1, 8)}')"
	[ "${#ruleidbase}" = "8" ] || return 1
	case "$ruleidbase" in *[!0-9a-f]*) return 1 ;; esac
	ruleidbase="$(printf '%u' "0x$ruleidbase")" || return 1
	ruleid="r$ruleidbase"
	ruleidsuffix="0"
	while awk -F '\t' -v id="$ruleid" '($1 == "R2" && $2 == id) || $4 == id {found=1} END {exit !found}' \
		"${5:-$skynetrules}" ${6:+"$6"} 2>/dev/null; do
		ruleidsuffix=$((ruleidsuffix + 1))
		ruleid="r${ruleidbase}-${ruleidsuffix}"
	done
	unset "ruleidsource" "ruleidbase" "ruleidsuffix"
}

Append_R2_Rule() {
	ruleappendfile="$1"
	ruleappendtarget="$2"
	ruleappendtype="$3"
	ruleappendvalue="$4"
	ruleappendcomment="$5"
	ruleappendstate="$6"
	ruleappendcreated="$7"
	ruleappendexpires="$8"
	ruleappenddata="$9"
	if awk -F '\t' -v target="$ruleappendtarget" -v type="$ruleappendtype" -v value="$ruleappendvalue" \
		'$1 == "R2" && $3 == target && $4 == type && tolower($5) == tolower(value) {found=1} END {exit !found}' "$ruleappendfile" 2>/dev/null; then
		return 0
	fi
	New_Rule_ID "$ruleappendtarget" "$ruleappendtype" "$ruleappendvalue" "$ruleappendcreated" "$ruleappendfile" || return 1
	printf 'R2\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ruleid" "$ruleappendtarget" "$ruleappendtype" \
		"$ruleappendvalue" "$ruleappendcomment" "$ruleappendstate" "$ruleappendcreated" "$ruleappendexpires" "$ruleappenddata" >> "$ruleappendfile"
}

Initialize_Rule_Registry() {
	# Fresh v9 installations start with an empty current-format registry.
	if [ -e "$skynetrules" ] || [ -L "$skynetrules" ]; then Validate_Rule_Registry "$skynetrules"; return "$?"; fi
	ruleregistrytmp="$skynetrules.tmp.$$"
	mkdir -p "$rulesdatadir" && true > "$ruleregistrytmp" && chmod 600 "$ruleregistrytmp" && mv -f "$ruleregistrytmp" "$skynetrules"
}

Migrate_V8_Rule_Registry() {
	# v8 stored ownership in IPSet comments. A complete R2 file can exist only
	# after an interrupted v8 upgrade; reuse it without importing its rows again.
	if [ -e "$skynetrules" ] || [ -L "$skynetrules" ]; then
		Validate_Rule_Registry "$skynetrules" || { Log error -s "Invalid Rule Registry - Existing File Retained"; return 1; }
		return 0
	fi
	ruleregistrysource="$skynetipset"
	[ -f "$ruleregistrysource" ] && [ ! -L "$ruleregistrysource" ] || return 1
	ruleregistrytmp="$skynetrules.tmp.$$"
	rulemigrationdir="$TMP_DIR/rules-migration.$$"
	rulemigrationsource="$TMP_DIR/rules-v8.$$"
	mkdir -p "$rulesdatadir" "$rulemigrationdir" || return 1
	true > "$ruleregistrytmp" || return 1
	if Time_Is_Ready; then ruleregistryepoch="$(date +%s)"; else ruleregistryepoch="0"; fi
	awk -v created="$ruleregistryepoch" '
		function saved_comment(line, position, value) {
			position = index(line, "comment \"")
			if (!position) return ""
			value = substr(line, position + 9)
			sub(/\"$/, "", value)
			return value
		}
		function emit(target, type, value, detail, key) {
			if (type == "ip") sub(/\/32$/, "", value)
			key = target SUBSEP type SUBSEP tolower(value)
			if (value == "") return
			gsub(/[[:cntrl:]]/, " ", detail)
			gsub(/[\\"]/, " ", detail)
			detail = substr(detail, 1, 242)
			if (key in seen) return
			seen[key] = 1
			printf "%s\t%s\t%s\tC%s\tenabled\t%s\n", target, type, value, detail, created
		}
		$1 == "add" {
			comment = saved_comment($0)
			if (index(comment, "ManualBanD: ") == 1) {
				value = substr(comment, 13); emit("ban", "domain", tolower(value), ""); next
			}
			if (index(comment, "ManualWlistD: ") == 1) {
				value = substr(comment, 15); emit("whitelist", "domain", tolower(value), ""); next
			}
			if (index(comment, "ASN: AS") == 1) {
				value = substr(comment, 6); sub(/[[:space:]].*$/, "", value)
				target = $2 == "Skynet-Whitelist" ? "whitelist" : "ban"
				emit(target, "asn", toupper(value), ""); next
			}
			if (index(comment, "ManualBan: ") == 1) {
				emit("ban", "ip", $3, substr(comment, 12)); next
			}
			if (index(comment, "ManualRBan: ") == 1) {
				emit("ban", "range", $3, substr(comment, 13)); next
			}
			if (index(comment, "ManualWlist: ") == 1) {
				type = index($3, "/") && $3 !~ /\/32$/ ? "range" : "ip"
				emit("whitelist", type, $3, substr(comment, 14))
			}
		}
	' "$ruleregistrysource" > "$rulemigrationsource" || return 1
	while IFS="$(printf '\t')" read -r ruletarget ruletype rulevalue rulecomment rulestate rulecreated; do
		[ -n "$ruletarget" ] || continue
		ruledata="-"
		if [ "$ruletype" = "asn" ]; then
			ruledatawork="$rulemigrationdir/asn-${ruletarget}-${rulevalue}.work"
			awk -v expected="$rulevalue" -v target="$ruletarget" '$1 == "add" {
				if (($2 == "Skynet-Whitelist" ? "whitelist" : "ban") != target) next
				position=index($0,"comment \""); if (!position) next
				comment=substr($0,position+9); sub(/\"$/, "", comment)
				if (index(comment, "ASN: ") != 1) next
				value=substr(comment,6); sub(/[[:space:]].*$/, "", value)
				if (toupper(value) == expected) print $3
			}' "$ruleregistrysource" | awk '!seen[$0]++' > "$ruledatawork"
			[ -s "$ruledatawork" ] || { rm -f "$ruledatawork"; continue; }
			ruledatahash="$(SHA256_Hash "$ruledatawork" 2>/dev/null)"
			[ -n "$ruledatahash" ] || return 1
			ruledata="asn-${ruletarget}-${rulevalue}-${ruledatahash}.list"
			if [ ! -f "$rulemigrationdir/$ruledata" ]; then mv -f "$ruledatawork" "$rulemigrationdir/$ruledata" || return 1; else rm -f "$ruledatawork"; fi
		fi
		Append_R2_Rule "$ruleregistrytmp" "$ruletarget" "$ruletype" "$rulevalue" "$rulecomment" "$rulestate" "$rulecreated" 0 "$ruledata" || return 1
	done < "$rulemigrationsource"

	# v8 imports had no registry rows. Preserve each distinguishable target and
	# exact comment as one group with immutable normalized membership.
	awk '
		$1 == "add" {
			position=index($0,"comment \""); if (!position) next
			comment=substr($0,position+9); sub(/\"$/, "", comment)
			if (index(comment,"Imported: ") != 1) next
			target=$2 == "Skynet-Whitelist" ? "whitelist" : "ban"
			print target "\t" comment
		}' "$ruleregistrysource" | awk -F '\t' '!seen[$1 SUBSEP $2]++' > "$rulemigrationdir/imports"
	ruleimportnumber="0"
	while IFS="$(printf '\t')" read -r ruletarget rulelegacycomment; do
		[ -n "$ruletarget" ] || continue
		ruleimportnumber=$((ruleimportnumber + 1))
		rulevalue="legacy-import-$ruleimportnumber"
		ruledatawork="$rulemigrationdir/import-${rulevalue}.work"
		awk -v target="$ruletarget" -v expected="$rulelegacycomment" '$1 == "add" {
			position=index($0,"comment \""); if (!position) next
			comment=substr($0,position+9); sub(/\"$/, "", comment)
			rowtarget=$2 == "Skynet-Whitelist" ? "whitelist" : "ban"
			if (rowtarget == target && comment == expected) print $3
		}' "$ruleregistrysource" | awk '!seen[$0]++' > "$ruledatawork" || return 1
		[ -s "$ruledatawork" ] || return 1
		ruledatahash="$(SHA256_Hash "$ruledatawork" 2>/dev/null)"
		[ -n "$ruledatahash" ] || return 1
		ruledata="import-${rulevalue}-${ruledatahash}.list"
		mv -f "$ruledatawork" "$rulemigrationdir/$ruledata" || return 1
		Append_R2_Rule "$ruleregistrytmp" "$ruletarget" import "$rulevalue" "C${rulelegacycomment#Imported: }" enabled "$ruleregistryepoch" 0 "$ruledata" || return 1
	done < "$rulemigrationdir/imports"

	rulemigrationstatus="0"
	rulemigrationpublished=""
	for rulemigrationfile in "$rulemigrationdir"/*.list; do
		[ -f "$rulemigrationfile" ] || continue
		rulemigrationtarget="$rulesdatadir/$(basename "$rulemigrationfile")"
		if [ -f "$rulemigrationtarget" ] || [ -L "$rulemigrationtarget" ] || [ -d "$rulemigrationtarget" ]; then
			if [ ! -f "$rulemigrationtarget" ] || [ -L "$rulemigrationtarget" ] \
				|| ! cmp -s "$rulemigrationfile" "$rulemigrationtarget"; then rulemigrationstatus="1"; break; fi
			continue
		fi
		rulemigrationtmp="${rulemigrationtarget}.tmp.$$"
		if ! cp -f "$rulemigrationfile" "$rulemigrationtmp" || ! chmod 600 "$rulemigrationtmp" \
			|| ! mv -f "$rulemigrationtmp" "$rulemigrationtarget"; then
			rulemigrationstatus="1"
			break
		fi
		rulemigrationpublished="${rulemigrationpublished}${rulemigrationpublished:+ }$rulemigrationtarget"
	done
	if [ "$rulemigrationstatus" != "0" ] || ! Validate_Rule_Registry "$ruleregistrytmp" \
		|| ! chmod 600 "$ruleregistrytmp" || ! mv -f "$ruleregistrytmp" "$skynetrules"; then
		rm -f "$ruleregistrytmp"
		for rulemigrationtarget in $rulemigrationpublished; do rm -f "$rulemigrationtarget"; done
		return 1
	fi
	rulemigrationpublished=""
	return 0
}

Stage_Rule_Registry_Request() {
	# Request rows contain type, normalized value, optional sidecar basename and
	# optional C-prefixed comment. The prefix preserves empty comments in ash read.
	# Existing IDs and creation times survive edits; expiry is always absolute.
	rulestageaction="$1"
	rulestagetarget="$2"
	rulestagerequest="$3"
	Validate_IPSet_Comment "$4" 242 || return 2
	rulestagecomment="$4"
	rulestageexpires="${5:-0}"
	rulestagefile="${skynetrules}.tmp.$$"
	rulestageprepared="$TMP_DIR/rules-prepared.$$"
	rulestagestatusfile="$TMP_DIR/rules-stage-status.$$"
	case "$rulestageaction:$rulestagetarget" in add:ban|add:whitelist|remove:ban|remove:whitelist) ;; *) return 2 ;; esac
	case "$rulestageexpires" in ""|*[!0-9]*) return 2 ;; esac
	[ "$rulestageaction" != "add" ] || Time_Is_Ready || return 2
	[ -s "$rulestagerequest" ] || return 2
	rulestagecomment="C$rulestagecomment"
	if Time_Is_Ready; then rulestageepoch="$(date +%s)"; else rulestageepoch="0"; fi
	true > "$rulestageprepared" && true > "$rulestagestatusfile" || return 1
	while IFS="$(printf '\t')" read -r rulerequesttype rulerequestvalue rulerequestdata rulerequestcomment; do
		[ -n "$rulerequesttype" ] && [ -n "$rulerequestvalue" ] || return 2
		rulerequestdata="${rulerequestdata:--}"
		rulerequestcomment="${rulerequestcomment:-$rulestagecomment}"
		case "$rulerequestcomment" in C*) ;; *) return 2 ;; esac
		if [ "$rulerequestcomment" != "$rulestagecomment" ]; then
			Validate_IPSet_Comment "${rulerequestcomment#C}" 242 || return 2
		fi
		rulerequestid="$(awk -F '\t' -v target="$rulestagetarget" -v type="$rulerequesttype" -v value="$rulerequestvalue" \
			'$1 == "R2" && $3 == target && $4 == type && tolower($5) == tolower(value) {print $2; exit}' "$skynetrules")"
		if [ -z "$rulerequestid" ]; then
			New_Rule_ID "$rulestagetarget" "$rulerequesttype" "$rulerequestvalue" "$rulestageepoch" "$skynetrules" "$rulestageprepared" || return 1
			rulerequestid="$ruleid"
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$rulerequesttype" "$rulerequestvalue" "$rulerequestdata" "$rulerequestid" "$rulerequestcomment" >> "$rulestageprepared" || return 1
	done < "$rulestagerequest"
	awk -F '\t' -v action="$rulestageaction" -v target="$rulestagetarget" \
		-v created="$rulestageepoch" -v expires="$rulestageexpires" \
		-v requests="$rulestageprepared" -v statusfile="$rulestagestatusfile" -v now="$rulestageepoch" '
		BEGIN {
			while ((getline < requests) > 0) {
				key = $1 SUBSEP tolower($2)
				wanted[key] = $2
				types[key] = $1
				data[key] = $3
				ids[key] = $4
				details[key] = $5
				order[++count] = key
			}
			close(requests)
		}
		{
			key = $4 SUBSEP tolower($5)
			if ($1 == "R2" && $9 > 0 && $9 <= now) {
				# An expired row still satisfies an explicit removal until pruned.
				if (action == "remove" && $3 == target && key in wanted) found[key] = 1
				changed++; next
			}
			if ($3 == target && key in wanted) {
				found[key] = 1
				if (action == "remove") {changed++; next}
				if (expires > 0 && $9 == 0) {
					permanent++
					print
					next
				}
				old = $6 SUBSEP $7 SUBSEP $9 SUBSEP $10
				if (details[key] != "C") $6 = details[key]
				$7 = "enabled"
				$9 = expires
				if (data[key] != "-") $10 = data[key]
				if (old != $6 SUBSEP $7 SUBSEP $9 SUBSEP $10) changed++
			}
			print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8 "\t" $9 "\t" $10
		}
		END {
			if (action == "remove") {
				for (key in wanted) if (!found[key]) missing = 1
				exit missing ? 2 : 0
			}
			for (i = 1; i <= count; i++) {
				key = order[i]
				if (!found[key]++) {
					printf "R2\t%s\t%s\t%s\t%s\t%s\tenabled\t%s\t%s\t%s\n", ids[key], target, types[key], wanted[key], details[key], created, expires, data[key]
					changed++
				}
			}
			print "changed\t" changed + 0 > statusfile
			print "permanent\t" permanent + 0 >> statusfile
		}
	' "$skynetrules" > "$rulestagefile"
	rulestagestatus="$?"
	if [ "$rulestagestatus" != "0" ]; then
		rm -f "$rulestagefile"
		return "$rulestagestatus"
	fi
	rulestagechanged="$(awk -F '\t' '$1 == "changed" {print $2}' "$rulestagestatusfile")"
	rulestagepermanent="$(awk -F '\t' '$1 == "permanent" {print $2}' "$rulestagestatusfile")"
	rulestagechanged="${rulestagechanged:-0}"
	rulestagepermanent="${rulestagepermanent:-0}"
	Validate_Rule_Registry "$rulestagefile"
}

Stage_Rule_Registry() {
	# Stage a complete single-type add/remove request without changing live state.
	rulestagetype="$3"
	rulestagevalues="$4"
	rulestagerequest="$TMP_DIR/rules-request.$$"
	case "$rulestagetype" in ip|range|domain|asn) ;; *) return 2 ;; esac
	[ "${#rulestagevalues}" -gt "0" ] || return 2
	awk -v type="$rulestagetype" '{for (i = 1; i <= NF; i++) if (!seen[tolower($i)]++) print type "\t" $i "\t-"}' \
		> "$rulestagerequest" <<EOF || return 1
$rulestagevalues
EOF
	Stage_Rule_Registry_Request "$1" "$2" "$rulestagerequest" "$5" "${6:-0}"
	rulestagestatus="$?"
	rm -f "$rulestagerequest"
	return "$rulestagestatus"
}

Stage_Rule_Registry_Clear() {
	rulestagetarget="$1"
	case "$rulestagetarget" in ban|whitelist) ;; *) return 2 ;; esac
	rulestagefile="${skynetrules}.tmp.$$"
	awk -F '\t' -v target="$rulestagetarget" '$1 == "R2" && $3 == target {next} {print}' \
		"$skynetrules" > "$rulestagefile"
	rulestagestatus="$?"
	if [ "$rulestagestatus" = "0" ] && Validate_Rule_Registry "$rulestagefile"; then return 0; fi
	rm -f "$rulestagefile"
	[ "$rulestagestatus" != "0" ] && return "$rulestagestatus"
	return 1
}

Stage_Rule_Registry_Remove_ID() {
	ruleremoveid="$1"
	printf '%s\n' "$ruleremoveid" | grep -qE '^r[0-9]+(-[0-9]+)?$' || return 2
	rulestagefile="${skynetrules}.tmp.$$"
	ruleremoverow="$(awk -F '\t' -v id="$ruleremoveid" '$1 == "R2" && $2 == id {print; exit}' "$skynetrules")"
	[ -n "$ruleremoverow" ] || return 2
	if ! awk -F '\t' -v id="$ruleremoveid" '$1 == "R2" && $2 == id {next} {print}' "$skynetrules" > "$rulestagefile" \
		|| ! Validate_Rule_Registry "$rulestagefile"; then rm -f "$rulestagefile"; return 1; fi
	IFS="$(printf '\t')" read -r _ruleremoveversion ruleremoveid ruleremovetarget ruleremovetype ruleremovevalue ruleremovecomment _ruleremovestate _ruleremovecreated _ruleremoveexpires _ruleremovedata <<EOF
$ruleremoverow
EOF
}

Remove_Registered_Rule_ID() {
	Stage_Rule_Registry_Remove_ID "$1" || return "$?"
	if [ "$ruleremovetype" = "domain" ]; then
		Update_Domain_Rules "$rulestagefile" cached
	else
		Apply_Rule_Registry_Candidate "$rulestagefile" remove
	fi
}

Remove_Registered_Comment_Rules() {
	case "$1" in ban|whitelist) ;; *) return 2 ;; esac
	registeredcommentmatches="$TMP_DIR/rules-comment-matches.$$"
	rulestagefile="${skynetrules}.tmp.$$"
	SKYNET_COMMENT_SEARCH="$2" awk -F '\t' -v target="$1" -v matches="$registeredcommentmatches" '
		BEGIN { text = ENVIRON["SKYNET_COMMENT_SEARCH"]; printf "%s", "" > matches }
		$1 == "R2" && $3 == target && ($4 == "ip" || $4 == "range") && index(substr($6, 2), text) {
			print $5 > matches
			count++
			next
		}
		{ print }
		END { if (close(matches)) exit 1; if (!count) exit 2 }
	' "$skynetrules" > "$rulestagefile"
	registeredcommentstatus="$?"
	if [ "$registeredcommentstatus" != "0" ]; then
		rm -f "$rulestagefile" "$registeredcommentmatches"
		return "$registeredcommentstatus"
	fi
	if ! Validate_Rule_Registry "$rulestagefile" \
		|| ! registeredcommententries="$(Sanitize_Action_Field 8192 < "$registeredcommentmatches")"; then
		rm -f "$rulestagefile" "$registeredcommentmatches"
		return 1
	fi
	rm -f "$registeredcommentmatches"
	Apply_Rule_Registry_Candidate "$rulestagefile" remove
}

Publish_Staged_Rule_Registry() {
	[ -n "$rulestagefile" ] && [ -f "$rulestagefile" ] || return 1
	[ ! -L "$skynetrules" ] || return 1
	ruleregistrybackup="$TMP_DIR/rules-old.$$"
	cp -f "$skynetrules" "$ruleregistrybackup" 2>/dev/null || return 1
	if chmod 600 "$rulestagefile" && mv -f "$rulestagefile" "$skynetrules"; then
		rulestagefile=""
		return 0
	fi
	rm -f "$rulestagefile"
	return 1
}

Require_Rule_Registry() {
	Validate_Rule_Registry "$skynetrules" && return 0
	echo "[*] Rule Registry Is Unavailable Or Invalid - No Changes Made"
	echo
	exit 1
}

Ensure_User_IPSets() {
	# User sets are disposable outputs of the registry. Repair incompatible sets
	# before compiling the current policy.
	useripsetnames="$(ipset -n list 2>/dev/null)" || return 1
	for useripset in Skynet-UserBans Skynet-TemporaryBans Skynet-UserWhitelist; do
		if printf '%s\n' "$useripsetnames" | grep -qxF "$useripset"; then
			if [ "$useripset" = "Skynet-TemporaryBans" ]; then useripsetmode="temporary"; else useripsetmode="permanent"; fi
			if ! Compiled_IPSet_Schema_Is_Valid "$useripset" "$useripsetmode"; then
				ipset -q del Skynet-Master "$useripset" 2>/dev/null
				ipset -q del Skynet-MasterWL "$useripset" 2>/dev/null
				ipset -q destroy "$useripset" 2>/dev/null || return 1
			fi
		fi
	done
	Ensure_IPSet Skynet-UserBans || return 1
	Ensure_IPSet Skynet-TemporaryBans || return 1
	Ensure_IPSet Skynet-UserWhitelist || return 1
	Update_IPSet add Skynet-Master Skynet-UserBans || return 1
	Update_IPSet add Skynet-Master Skynet-TemporaryBans || return 1
	Update_IPSet add Skynet-MasterWL Skynet-UserWhitelist || return 1
}

Compiled_IPSet_Schema_Is_Valid() {
	compiledsetname="$1"
	compiledsetmode="$2"
	compiledsetcreate="${3:-}"
	if [ -z "$compiledsetcreate" ]; then
		compiledsetcreate="$(Read_IPSet_Schema "$compiledsetname")" || return 1
	fi
	case "$compiledsetcreate" in "create $compiledsetname hash:net "*) ;; *) return 1 ;; esac
	case " $compiledsetcreate " in *" comment "*|*" counters "*|*" skbinfo "*) return 1 ;; esac
	case "$compiledsetmode: $compiledsetcreate " in
		temporary:*" timeout 0"*) return 0 ;;
		temporary:*) return 1 ;;
		permanent:*" timeout "*) return 1 ;;
		permanent:*) return 0 ;;
		*) return 1 ;;
	esac
}

Validate_Rule_Data_File() {
	[ -s "$1" ] && [ ! -L "$1" ] || return 1
	# Only import data may carry a bounded inline label. Treat it as text, never
	# as restore syntax. Plain v8 membership files remain valid without migration.
	awk -v type="${2:-}" '
		BEGIN {
			blocks[32] = 1
			for (i = 31; i >= 0; i--) blocks[i] = blocks[i + 1] * 2
		}
		/^$/ {next}
		{
			line = $0
			if (type == "import" && (position = index(line, " # "))) {
				label = substr(line, position + 3)
				if (label == "" || length(label) > 242 || label ~ /[[:cntrl:]]/ || label ~ /^ | $/) exit 1
				line = substr(line, 1, position - 1)
			}
			sub(/\/32$/, "", line)
			slash = index(line, "/")
			ip = slash ? substr(line, 1, slash - 1) : line
			if (ip !~ /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/) exit 1
			if (slash) {
				prefix = substr(line, slash + 1)
				if (prefix !~ /^(0|[1-9][0-9]?)$/ || prefix + 0 > 31) exit 1
				split(ip, octet, ".")
				value = (((octet[1] * 256) + octet[2]) * 256 + octet[3]) * 256 + octet[4]
				if (value % blocks[prefix + 0]) exit 1
			}
			count++
		}
		END {if (!count) exit 1}
	' "$1"
}

Validate_Rule_Data_Reference() {
	ruledatatype="$1"
	ruledataname="$2"
	ruledatafile="$3"
	case "$ruledatatype" in
		asn) printf '%s\n' "$ruledataname" | grep -qE '^asn-(ban|whitelist)-AS[0-9]{1,6}-[0-9a-f]{64}\.list$' || return 1 ;;
		import) printf '%s\n' "$ruledataname" | grep -qE '^import-[A-Za-z0-9._-]+-[0-9a-f]{64}\.list$' || return 1 ;;
		*) return 1 ;;
	esac
	ruledataexpected="${ruledataname%.list}"
	ruledataexpected="${ruledataexpected##*-}"
	[ "$(SHA256_Hash "$ruledatafile" 2>/dev/null)" = "$ruledataexpected" ]
}

Prune_Unreferenced_Rule_Data() {
	# Failed policy recovery may still need sidecars absent from the live registry.
	[ "${userrollbackpreserve:-0}" != "1" ] && [ "${domainrollbackpreserve:-0}" != "1" ] || return 1
	# ASN and import sidecars are immutable. Files not referenced by the committed
	# registry cannot affect policy. Read ownership once and refuse cleanup if the
	# registry cannot be read, rather than treating an I/O error as an unused file.
	ruleprunecandidates="$TMP_DIR/rule-data-candidates.$$"
	rulepruneunused="$TMP_DIR/rule-data-unused.$$"
	printf '%s\n' "$rulesdatadir"/asn-*.list "$rulesdatadir"/import-*.list > "$ruleprunecandidates" || return 1
	if ! awk -F '\t' -v registry="$skynetrules" '
		BEGIN {
			while ((status = getline line < registry) > 0) {
				if (split(line, field, "\t") != 10 || field[1] != "R2") exit 1
				used[field[10]] = 1
			}
			close(registry)
			if (status < 0) exit 1
		}
		{ name = $0; sub(/.*\//, "", name); if (!(name in used)) print }
	' "$ruleprunecandidates" > "$rulepruneunused"; then
		rm -f "$ruleprunecandidates" "$rulepruneunused"
		return 1
	fi
	ruleprunedatastatus="0"
	while IFS= read -r rulesidecar; do
		[ -e "$rulesidecar" ] || continue
		rm -f "$rulesidecar" || ruleprunedatastatus="1"
	done < "$rulepruneunused"
	rm -f "$ruleprunecandidates" "$rulepruneunused"
	return "$ruleprunedatastatus"
}

Validate_Compiled_Rule_Data() {
	# Immutable sidecars are shared by reason and set compilation. Reuse successful
	# validation only within one state-locked transaction, never across requests.
	if [ "${rulevalidationactive:-0}" = "1" ]; then
		case " $rulevalidatedfiles " in *" $2 "*) return 0 ;; esac
	fi
	Validate_Rule_Data_File "$3" "$1" && Validate_Rule_Data_Reference "$1" "$2" "$3" || return 1
	if [ "${rulevalidationactive:-0}" = "1" ]; then
		rulevalidatedfiles="${rulevalidatedfiles}${rulevalidatedfiles:+ }$2"
	fi
	return 0
}

Build_Rule_Reason_Index() {
	# R2I rows expand logical ownership once when policy changes. Statistics can
	# then join reasons without reopening every ASN and import sidecar.
	ruleindexregistry="$1"
	ruleindexstage="$TMP_DIR/rule-reasons.$$"
	ruleindexhash="$(Rule_Reason_Index_Hash "$ruleindexregistry")"
	[ -n "$ruleindexhash" ] || return 1
	printf 'R2I\t%s\n' "$ruleindexhash" > "$ruleindexstage" || return 1
	ruleindexgroups="$TMP_DIR/rule-reason-groups.$$"
	awk -F '\t' '$7 == "enabled" && ($4 == "asn" || $4 == "import") {print $4 "\t" $10}' \
		"$ruleindexregistry" > "$ruleindexgroups" || return 1
	# Unlinking the input only occurs on immediate return; no further read follows.
	# shellcheck disable=SC2094
	while IFS="$(printf '\t')" read -r ruleindextype ruleindexdata; do
		Validate_Compiled_Rule_Data "$ruleindextype" "$ruleindexdata" "$rulesdatadir/$ruleindexdata" \
			|| { rm -f "$ruleindexgroups"; return 1; }
	done < "$ruleindexgroups"
	rm -f "$ruleindexgroups"
	# Stream registry order and sidecar provenance without a process per direct rule.
	skynet_rule_data_dir="$rulesdatadir" awk -F '\t' '
		$7 != "enabled" {next}
		$4 == "ip" || $4 == "range" {
			reason = substr($6, 2); if (reason == "") reason = "Manual Rule"
			printf "R2I\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $3, $4, $5, reason, $2, $9, $5
			next
		}
		$4 == "asn" || $4 == "import" {
			reason = substr($6, 2)
			if (reason == "") reason = $4 == "asn" ? "ASN: " $5 : "Imported Rule"
			file = ENVIRON["skynet_rule_data_dir"] "/" $10
			while ((status = getline row < file) > 0) {
				if (row !~ /[^[:space:]]/) continue
				split(row, fields, " "); entry = fields[1]; sub(/\/32$/, "", entry)
				position = index(row, " # "); label = position ? substr(row, position + 3) : reason
				type = index(entry, "/") ? "range" : "ip"
				printf "R2I\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $3, type, entry, label, $2, $9, $5
			}
			if (status < 0 || close(file)) exit 1
		}
	' "$ruleindexregistry" >> "$ruleindexstage"
}

Rule_Reason_Index_Hash() {
	# Domain ownership is resolved through its own manifest and never appears in
	# the compact address index. Excluding those rows avoids needless rebuilds.
	awk -F '\t' '$1 == "R2" && $7 == "enabled" && ($4 == "ip" || $4 == "range" || $4 == "asn" || $4 == "import")' "$1" 2>/dev/null \
		| SHA256_Hash 2>/dev/null
}

Rule_Reason_Index_Is_Current() {
	[ -s "$RULE_REASON_INDEX" ] && [ ! -L "$RULE_REASON_INDEX" ] || return 1
	ruleindexexpected="$(Rule_Reason_Index_Hash "$skynetrules")"
	[ -n "$ruleindexexpected" ] \
		&& [ "$(awk -F '\t' 'NR == 1 && $1 == "R2I" {print $2}' "$RULE_REASON_INDEX")" = "$ruleindexexpected" ]
}

Prepare_User_Rule_Sets() {
	# Compile logical owners into disposable sets. Publishing uses compatible swaps,
	# so no partially built user policy becomes visible to the firewall.
	rulecompilefile="$1"
	rulecompilenow="$2"
	rulecompilebanset="Skynet-UserBans-Tmp"
	rulecompiletempset="Skynet-TemporaryBans-Tmp"
	rulecompilewhitelistset="Skynet-UserWhitelist-Tmp"
	rulecompilerestore="$TMP_DIR/rules-compile.$$"
	rulecompiledeadlines="$TMP_DIR/rules-deadlines.$$"
	rulecompilecountfile="$TMP_DIR/rules-counts.$$"
	cleanupipsets="${cleanupipsets}${cleanupipsets:+ }$rulecompilebanset $rulecompiletempset $rulecompilewhitelistset"
	Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
	true > "$rulecompilerestore" && true > "$rulecompiledeadlines" || return 1
	rulecompilegroups="$TMP_DIR/rule-compile-groups.$$"
	awk -F '\t' -v now="$rulecompilenow" '
		$7 == "enabled" && ($4 == "asn" || $4 == "import") && ($9 == "0" || (now > 0 && $9 > now)) {print $4 "\t" $10}
	' "$rulecompilefile" > "$rulecompilegroups" || return 1
	# Unlinking the input only occurs on immediate return; no further read follows.
	# shellcheck disable=SC2094
	while IFS="$(printf '\t')" read -r ruletype ruledateref; do
		Validate_Compiled_Rule_Data "$ruletype" "$ruledateref" "$rulesdatadir/$ruledateref" \
			|| { rm -f "$rulecompilegroups"; return 1; }
	done < "$rulecompilegroups"
	rm -f "$rulecompilegroups"
	# Keep direct and grouped owners in registry order while streaming each sidecar.
	if ! skynet_rule_data_dir="$rulesdatadir" awk -F '\t' -v now="$rulecompilenow" \
		-v bans="$rulecompilebanset" -v whitelist="$rulecompilewhitelistset" \
		-v restore="$rulecompilerestore" -v deadlines="$rulecompiledeadlines" -v counts="$rulecompilecountfile" '
		function emit(entry, expires, target) {
			if (target == "whitelist" || expires == "0") {
				printf "add %s %s\n", target == "whitelist" ? whitelist : bans, entry > restore
				if (target == "whitelist") whitelist_count++; else ban_count++
				wrote_restore = 1
			} else if (now > 0 && expires > now) {
				printf "%s\t%s\n", entry, expires > deadlines
				wrote_deadlines = 1
			}
		}
		$7 != "enabled" {next}
		$4 == "ip" || $4 == "range" {emit($5, $9, $3); next}
		($4 == "asn" || $4 == "import") && ($9 == "0" || (now > 0 && $9 > now)) {
			file = ENVIRON["skynet_rule_data_dir"] "/" $10
			group_target = $3; group_expires = $9
			if (group_expires > 0) {
				while ((status = getline row < file) > 0) {
					if (row != "") emit(row, group_expires, group_target)
				}
			} else {
				group_set = group_target == "whitelist" ? whitelist : bans; group_count = 0
				while ((status = getline row < file) > 0) {
					if (row == "") continue
					position = index(row, " # ")
					printf "add %s %s\n", group_set, position ? substr(row, 1, position - 1) : row > restore
					group_count++
				}
				if (group_target == "whitelist") whitelist_count += group_count; else ban_count += group_count
				if (group_count) wrote_restore = 1
			}
			if (status < 0 || close(file)) exit 1
		}
		END {
			if ((wrote_restore && close(restore)) || (wrote_deadlines && close(deadlines))) exit 1
			printf "%.0f %.0f\n", ban_count, whitelist_count > counts
			if (close(counts)) exit 1
		}
	' "$rulecompilefile"; then return 1; fi
	if ! read -r rulecompilecounts < "$rulecompilecountfile"; then rm -f "$rulecompilecountfile"; return 1; fi
	rm -f "$rulecompilecountfile"
	if ! Create_Sized_IPSet "$rulecompilebanset" Skynet-UserBans "${rulecompilecounts%% *}" \
		|| ! Create_Sized_IPSet "$rulecompilewhitelistset" Skynet-UserWhitelist "${rulecompilecounts#* }" \
		|| ! ipset restore -! < "$rulecompilerestore"; then
		Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
		return 1
	fi
	# Calculate remaining lifetimes after large imports have finished compiling
	# and restoring, so that work cannot extend an absolute expiry deadline.
	rulecompilecount="$(wc -l < "$rulecompiledeadlines")" || return 1
	Create_Sized_IPSet "$rulecompiletempset" Skynet-TemporaryBans "$rulecompilecount" || return 1
	if [ -s "$rulecompiledeadlines" ]; then
		# Several ASNs or direct rules may own the same network. Retain its latest
		# deadline regardless of registry order; other permanent owners stay separate.
		awk -F '\t' -v now="$(date +%s)" -v setname="$rulecompiletempset" '
			{sub(/\/32$/, "", $1)}
			$2 > now && $2 > deadline[$1] {deadline[$1] = $2}
			END {for (ip in deadline) printf "add %s %s timeout %d\n", setname, ip, deadline[ip] - now}
		' "$rulecompiledeadlines" > "$rulecompilerestore" || return 1
	else
		true > "$rulecompilerestore" || return 1
	fi
	ipset restore -! < "$rulecompilerestore" || return 1
	return 0
}

Publish_User_Rule_Sets() {
	# After each swap the temporary name holds the previous live set, allowing the
	# complete three-set transaction to be reversed before returning a failure.
	userbanswapped="0"; usertempswapped="0"; userwhitelistswapped="0"
	if ! ipset swap "$rulecompilebanset" Skynet-UserBans 2>/dev/null; then return 1; fi
	userbanswapped="1"
	if ! ipset swap "$rulecompiletempset" Skynet-TemporaryBans 2>/dev/null; then
		Rollback_User_Rule_Sets
		return 1
	fi
	usertempswapped="1"
	if ! ipset swap "$rulecompilewhitelistset" Skynet-UserWhitelist 2>/dev/null; then
		Rollback_User_Rule_Sets
		return 1
	fi
	userwhitelistswapped="1"
	return 0
}

Preserve_User_Rule_Recovery() {
	userrollbackpreserve="1"
	Log error -s "User Rule Recovery Failed - Recovery Files Retained ($TMP_DIR)"
}

Rollback_User_Rule_Sets() {
	userrollbackstatus="0"
	if [ "${userwhitelistswapped:-0}" = "1" ]; then
		if ipset swap "$rulecompilewhitelistset" Skynet-UserWhitelist 2>/dev/null; then userwhitelistswapped="0"; else userrollbackstatus="1"; fi
	fi
	if [ "${usertempswapped:-0}" = "1" ]; then
		if ipset swap "$rulecompiletempset" Skynet-TemporaryBans 2>/dev/null; then usertempswapped="0"; else userrollbackstatus="1"; fi
	fi
	if [ "${userbanswapped:-0}" = "1" ]; then
		if ipset swap "$rulecompilebanset" Skynet-UserBans 2>/dev/null; then userbanswapped="0"; else userrollbackstatus="1"; fi
	fi
	[ "$userrollbackstatus" = "0" ] || Preserve_User_Rule_Recovery
	return "$userrollbackstatus"
}

Build_V8_Base_Snapshot() {
	# v8 has already unloaded. Exclude only ownership recovered into R2 before
	# loading base entries; keep automatic bans, IoT and unclassified entries.
	awk -v registry="$skynetrules" '
		BEGIN {
			while ((getline line < registry) > 0) {
				split(line, field, "\t")
				if (field[1] != "R2") continue
				owned[field[3] SUBSEP field[4] SUBSEP tolower(field[5])] = 1
				if (field[4] == "import") imported[field[3] SUBSEP "Imported: " substr(field[6], 2)] = 1
			}
			close(registry)
		}
		$2 !~ /^Skynet-(Blacklist|BlockedRanges|Whitelist|IOT)$/ {next}
		$1 == "create" {print; next}
		$1 == "add" {
			position = index($0, "comment \"")
			comment = position ? substr($0, position + 9) : ""
			sub(/\"$/, "", comment)
			target = $2 == "Skynet-Whitelist" ? "whitelist" : "ban"
			type = ""; value = $3
			if (index(comment, "ManualBan: ") == 1) type = "ip"
			else if (index(comment, "ManualRBan: ") == 1) type = "range"
			else if (index(comment, "ManualWlist: ") == 1) type = index(value, "/") && value !~ /\/32$/ ? "range" : "ip"
			else if (index(comment, "ManualBanD: ") == 1) { type = "domain"; value = substr(comment, 13) }
			else if (index(comment, "ManualWlistD: ") == 1) { type = "domain"; value = substr(comment, 15) }
			else if (index(comment, "ASN: ") == 1) { type = "asn"; value = substr(comment, 6); sub(/[[:space:]].*$/, "", value) }
			if (type == "ip") sub(/\/32$/, "", value)
			if ((target SUBSEP type SUBSEP tolower(value)) in owned || (target SUBSEP comment) in imported) next
			print
		}
	' "$skynetipset" > "$1"
}

Apply_Rule_Registry_Candidate() {
	# Do not overwrite recovery evidence or compound a partially restored policy.
	[ "${userrollbackpreserve:-0}" != "1" ] || return 1
	rulecandidate="$1"
	ruleregistrybackup=""
	ruleapplymode="${2:-normal}"
	case "$ruleapplymode" in normal|startup|remove) ;; *) return 2 ;; esac
	if ! Time_Is_Ready && [ "$ruleapplymode" = "normal" ]; then return 2; fi
	Validate_Rule_Registry "$rulecandidate" || return 1
	Ensure_User_IPSets || return 1
	rulevalidationactive="1"
	rulevalidatedfiles=""
	if ! Build_Rule_Reason_Index "$rulecandidate"; then
		unset "rulevalidationactive" "rulevalidatedfiles"
		return 1
	fi
	if Time_Is_Ready; then rulecompilenow="$(date +%s)"; else rulecompilenow="0"; fi
	if ! Prepare_User_Rule_Sets "$rulecandidate" "$rulecompilenow"; then
		unset "rulevalidationactive" "rulevalidatedfiles"
		rm -f "$ruleindexstage"
		return 1
	fi
	unset "rulevalidationactive" "rulevalidatedfiles"
	# User sets can be rebuilt from this registry and its immutable sidecars.
	# Keep each attempt separate when a complete-policy update retries recovery.
	userrecoverycount=$((${userrecoverycount:-0} + 1))
	userregistryold="$TMP_DIR/user-registry-old.$$.$userrecoverycount"
	cp -f "$skynetrules" "$userregistryold" || return 1
	trap '' INT TERM
	if ! Publish_User_Rule_Sets; then
		Set_Cleanup_Traps
		Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
		rm -f "$ruleindexstage"
		return 1
	fi
	if [ "$rulecandidate" != "$skynetrules" ]; then
		rulestagefile="$rulecandidate"
		if ! Publish_Staged_Rule_Registry; then
			Rollback_User_Rule_Sets
			Set_Cleanup_Traps
			Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
			rm -f "$ruleindexstage"
			return 1
		fi
	fi
	ruleindextmp="${RULE_REASON_INDEX}.tmp.$$"
	if ! cp -f "$ruleindexstage" "$ruleindextmp" || ! chmod 600 "$ruleindextmp" \
		|| ! mv -f "$ruleindextmp" "$RULE_REASON_INDEX"; then
		Rollback_User_Rule_Sets
		if [ -f "$ruleregistrybackup" ]; then
			ruleregistryrestore="${skynetrules}.tmp.$$"
			if ! cp -f "$ruleregistrybackup" "$ruleregistryrestore" || ! chmod 600 "$ruleregistryrestore" \
				|| ! mv -f "$ruleregistryrestore" "$skynetrules"; then Preserve_User_Rule_Recovery; fi
		fi
		Set_Cleanup_Traps
		Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
		rm -f "$ruleindexstage" "$ruleindextmp"
		return 1
	fi
	Set_Cleanup_Traps
	Destroy_IPSets "$rulecompilebanset" "$rulecompiletempset" "$rulecompilewhitelistset"
	rm -f "$ruleindexstage"
	[ "${defer_rule_data_prune:-0}" = "1" ] || Prune_Unreferenced_Rule_Data
	Time_Is_Ready || Mark_Time_Dependent_State_Pending || return 1
	nocfg="1"
	return 0
}

Apply_Complete_Rule_Registry_Candidate() {
	[ "${userrollbackpreserve:-0}" != "1" ] || return 1
	# User and domain sets have separate atomic publishers. Retain the old registry
	# and immutable sidecars until both publishers accept the same logical policy.
	completecandidate="$1"
	completeapplymode="${2:-normal}"
	completeold="$TMP_DIR/rules-complete-old.$$"
	cp -f "$skynetrules" "$completeold" || return 1
	defer_rule_data_prune="1"
	if ! Apply_Rule_Registry_Candidate "$completecandidate" "$completeapplymode"; then
		defer_rule_data_prune="0"
		if [ "${userrollbackpreserve:-0}" != "1" ]; then
			rm -f "$completeold"
			Prune_Unreferenced_Rule_Data
		fi
		return 1
	fi
	if Update_Domain_Rules "$skynetrules" cached; then
		defer_rule_data_prune="0"
		rm -f "$completeold"
		Prune_Unreferenced_Rule_Data
		return 0
	fi

	completerestore="${skynetrules}.tmp.$$"
	completerollback="0"
	if ! cp -f "$completeold" "$completerestore" \
		|| ! Apply_Rule_Registry_Candidate "$completerestore" remove; then
		Log error -s "Failed To Restore User Rule Registry"
		completerollback="1"
	elif ! Update_Domain_Rules "$skynetrules" cached; then
		Log error -s "Failed To Restore Domain Rule Policy"
		completerollback="1"
	fi
	defer_rule_data_prune="0"
	if [ "$completerollback" = "0" ]; then
		rm -f "$completeold" "$completerestore"
		Prune_Unreferenced_Rule_Data
	else
		# A failed second publisher must not discard the original complete policy
		# or prune immutable data needed to rebuild it during manual recovery.
		domainrollbackpreserve="1"
		Log error -s "Rule Registry Rollback Requires Manual Inspection - Recovery Files Retained ($TMP_DIR)"
	fi
	return 1
}

Apply_Registered_Manual_Rules() {
	# Commit registry intent, live IPSet members and persistent IPSet state as one
	# transaction. Whitelist precedence is enforced by the master rule; an existing
	# ban is retained so removing the whitelist restores the original policy.
	registeredaction="$1"
	registeredtarget="$2"
	registeredtype="$3"
	registeredcomment="$4"
	registeredvalues="$5"
	registeredexpires="${6:-0}"
	case "$registeredtarget:$registeredtype" in
		ban:ip|ban:range|whitelist:ip|whitelist:range) ;;
		*) return 2 ;;
	esac
	for registeredvalue in $registeredvalues; do
		registerednormalized="$(Normalize_IPSet_Entry "$registeredtype" "$registeredvalue")" || return 2
		[ "$registerednormalized" = "$registeredvalue" ] || return 2
	done
	Apply_Registered_Address_Rules "$registeredaction" "$registeredtarget" "$registeredvalues" "$registeredcomment" "$registeredexpires"
}

Apply_Registered_Address_Rules() {
	registeredaction="$1"
	registeredtarget="$2"
	registeredvalues="$3"
	registeredcomment="$4"
	registeredexpires="${5:-0}"
	registeredrequest="$TMP_DIR/registered-addresses.$$"
	true > "$registeredrequest" || return 1
	for registeredvalue in $registeredvalues; do
		if printf '%s\n' "$registeredvalue" | Is_IP; then
			registeredtype="ip"
		elif printf '%s\n' "$registeredvalue" | Is_Range; then
			registeredtype="range"
		else
			return 2
		fi
		registerednormalized="$(Normalize_IPSet_Entry "$registeredtype" "$registeredvalue")" || return 2
		[ "$registerednormalized" = "$registeredvalue" ] || return 2
		printf '%s\t%s\n' "$registeredtype" "$registeredvalue" >> "$registeredrequest" || return 1
	done
	if [ -n "$6" ]; then
		# Optional WebUI comment map must match the complete validated address batch.
		registeredannotated="$TMP_DIR/registered-comments.$$"
		awk -F '\t' -v comments="$6" '
			BEGIN {
				while ((getline line < comments) > 0) {
					if (split(line, field, "\t") != 2 || field[1] in detail) {invalid=1; break}
					detail[field[1]]=field[2]; count++
				}
				close(comments)
			}
			{ if (!($2 in detail) || seen[$2]++) invalid=1; print $0 "\t-\t" detail[$2]; rows++ }
			END {exit invalid || rows != count ? 2 : 0}
		' "$registeredrequest" > "$registeredannotated" || return 2
		mv -f "$registeredannotated" "$registeredrequest" || return 1
	fi
	Stage_Rule_Registry_Request "$registeredaction" "$registeredtarget" "$registeredrequest" "$registeredcomment" "$registeredexpires" || return "$?"
	if [ "$registeredaction" = "add" ] && [ "$rulestagechanged" = "0" ]; then
		rm -f "$rulestagefile"
		return 0
	fi
	if [ "$registeredaction" = "remove" ]; then
		Apply_Rule_Registry_Candidate "$rulestagefile" remove
	else
		Apply_Rule_Registry_Candidate "$rulestagefile"
	fi
}

Apply_Registered_ASN_Rules() {
	registeredaction="$1"
	registeredtarget="$2"
	registeredvalues="$3"
	registeredasnexpires="${4:-0}"
	registeredasncomment="${5:-}"
	case "$registeredaction:$registeredtarget" in add:ban|add:whitelist|remove:ban|remove:whitelist) ;; *) return 2 ;; esac
	if [ "$registeredaction" = "remove" ]; then
		Stage_Rule_Registry remove "$registeredtarget" asn "$registeredvalues" "" || return "$?"
		Apply_Rule_Registry_Candidate "$rulestagefile" remove
		return "$?"
	fi
	Time_Is_Ready || return 1
	# Keep request metadata outside the ASN download cleanup pattern.
	registeredrequest="$TMP_DIR/rules-asn-request.$$"
	true > "$registeredrequest" || return 1
	mkdir -p "$rulesdatadir" || return 1
	for registeredvalue in $registeredvalues; do
		if [ "$registeredasnexpires" -gt "0" ]; then
			registeredexistingdata="$(awk -F '\t' -v target="$registeredtarget" -v value="$registeredvalue" \
				'$1 == "R2" && $3 == target && $4 == "asn" && $5 == value && $9 == 0 {print $10; exit}' "$skynetrules")"
			if [ -n "$registeredexistingdata" ]; then
				printf 'asn\t%s\t%s\n' "$registeredvalue" "$registeredexistingdata" >> "$registeredrequest" || return 1
				continue
			fi
		fi
		asnraw="$TMP_DIR/asn-${registeredvalue}.$$"
		asnvalidated="${asnraw}.validated"
		asnpublic="${asnraw}.public"
		if ! Curl_Fetch -o "$asnraw" "https://asn.ipinfo.app/api/text/list/$registeredvalue" \
			|| ! Extract_IPList "$asnraw" "$asnvalidated" \
			|| ! Normalize_Public_IPList "$asnvalidated" "$asnpublic" \
			|| [ ! -s "$asnpublic" ]; then
			rm -f "$TMP_DIR"/asn-*.$$*
			Prune_Unreferenced_Rule_Data
			return 1
		fi
		asnhash="$(SHA256_Hash "$asnpublic" 2>/dev/null)"
		[ -n "$asnhash" ] || { Prune_Unreferenced_Rule_Data; return 1; }
		asndata="asn-${registeredtarget}-${registeredvalue}-${asnhash}.list"
		asntarget="$rulesdatadir/$asndata"
		asntmp="${asntarget}.tmp.$$"
		if ! cp -f "$asnpublic" "$asntmp" || ! chmod 600 "$asntmp" || ! mv -f "$asntmp" "$asntarget"; then
			rm -f "$asntmp" "$TMP_DIR"/asn-*.$$*
			Prune_Unreferenced_Rule_Data
			return 1
		fi
		printf 'asn\t%s\t%s\n' "$registeredvalue" "$asndata" >> "$registeredrequest" \
			|| { Prune_Unreferenced_Rule_Data; return 1; }
	done
	rm -f "$TMP_DIR"/asn-*.$$*
	Stage_Rule_Registry_Request add "$registeredtarget" "$registeredrequest" "$registeredasncomment" "$registeredasnexpires"
	registeredstatus="$?"
	if [ "$registeredstatus" != "0" ]; then Prune_Unreferenced_Rule_Data; return "$registeredstatus"; fi
	if ! Apply_Rule_Registry_Candidate "$rulestagefile"; then Prune_Unreferenced_Rule_Data; return 1; fi
	for asnsidecar in "$rulesdatadir"/asn-*.list; do
		[ -f "$asnsidecar" ] || continue
		awk -F '\t' -v data="${asnsidecar##*/}" '$1 == "R2" && $10 == data {found=1} END {exit !found}' "$skynetrules" \
			|| rm -f "$asnsidecar"
	done
	return 0
}

Apply_Registered_Import() {
	importtarget="$1"
	importsource="$2"
	importcomment="$3"
	importentries="$4"
	case "$importtarget" in ban|whitelist) ;; *) return 2 ;; esac
	Time_Is_Ready || return 1
	Validate_Rule_Data_File "$importentries" import || return 1
	importhash="$(SHA256_Hash "$importentries" 2>/dev/null)"
	New_Rule_ID "$importtarget" import "$importsource" "$(date +%s)" || return 1
	importid="$ruleid"
	importdata="import-${importid}-${importhash}.list"
	importdatatarget="$rulesdatadir/$importdata"
	importdatatmp="${importdatatarget}.tmp.$$"
	mkdir -p "$rulesdatadir" || return 1
	if ! cp -f "$importentries" "$importdatatmp" || ! chmod 600 "$importdatatmp" \
		|| ! mv -f "$importdatatmp" "$importdatatarget"; then rm -f "$importdatatmp"; return 1; fi
	importrequest="$TMP_DIR/import-request.$$"
	printf 'import\t%s\t%s\n' "$importid" "$importdata" > "$importrequest" \
		|| { Prune_Unreferenced_Rule_Data; return 1; }
	Stage_Rule_Registry_Request add "$importtarget" "$importrequest" "$importcomment" 0
	importstatus="$?"
	if [ "$importstatus" != "0" ]; then Prune_Unreferenced_Rule_Data; return "$importstatus"; fi
	if Apply_Rule_Registry_Candidate "$rulestagefile"; then return 0; fi
	Prune_Unreferenced_Rule_Data
	return 1
}

############################
#- Installation Integrity -#
############################

Publish_Skynet_Hook() {
	# Replace Skynet-owned lines beside the live hook, then publish atomically.
	# Other addons retain their entries even when upgrading older Skynet hooks.
	hookpath="$1"
	hookline="$2"
	hooktmp="${hookpath}.tmp.$$"
	if {
		sed '\~# Skynet~d' "$hookpath" &&
		printf '%s\n' "$hookline"
	} > "$hooktmp" && chmod 755 "$hooktmp" && mv -f "$hooktmp" "$hookpath"; then
		unset "hookpath" "hookline" "hooktmp"
		return 0
	fi
	rm -f "$hooktmp"
	unset "hookpath" "hookline" "hooktmp"
	return 1
}

Check_Skynet_Hook() {
	[ "$(grep -Fc '# Skynet' "$1" 2>/dev/null)" = "1" ] \
		&& grep -Fxq "$2" "$1" 2>/dev/null
}

Maintain_Script_Hooks() {
	# Ensure each script has a proper shebang.
	for name in "$@"; do
		path="/jffs/scripts/$name"
		if [ ! -f "$path" ]; then
			{ echo '#!/bin/sh'; echo; } > "$path" || return 1
		elif ! head -n1 "$path" | grep -q '^#!/bin/sh'; then
			sed -i '1s~^~#!/bin/sh\n~' "$path" || return 1
		fi
	done

	# Keep one canonical startup line for the current installation location.
	if [ -n "$skynetloc" ]; then
		firewallstarthook="sh /jffs/scripts/firewall start skynetloc=${skynetloc} # Skynet"
		if ! Check_Skynet_Hook /jffs/scripts/firewall-start "$firewallstarthook"; then
			Publish_Skynet_Hook /jffs/scripts/firewall-start "$firewallstarthook" || return 1
		fi
		unset "firewallstarthook"
	fi

	# Replace every older Skynet service-event entry with one dispatcher. Build
	# beside the live hook so an interrupted write leaves the original intact.
	serviceeventhook="case \"\$1:\$2\" in start:Skynet*) sh /jffs/scripts/firewall webui \"\$2\" ;; esac # Skynet"
	if ! Check_Skynet_Hook /jffs/scripts/service-event "$serviceeventhook"; then
		Publish_Skynet_Hook /jffs/scripts/service-event "$serviceeventhook" || return 1
	fi
	unset "serviceeventhook"

	Maintain_Swap_Hook || return 1

	# Archive correctly timed logs and persist changed base state during shutdown.
	servicesstophook='sh /jffs/scripts/firewall persist # Skynet'
	if ! Check_Skynet_Hook /jffs/scripts/services-stop "$servicesstophook"; then
		Publish_Skynet_Hook /jffs/scripts/services-stop "$servicesstophook" || return 1
	fi
	unset "servicesstophook"

	# Keep post-mount ready for the swap entry.
	if [ "$(wc -l < /jffs/scripts/post-mount)" -lt 2 ]; then
		echo >> /jffs/scripts/post-mount || return 1
	fi

	# Apply the required hook permissions.
	chmod 755 /jffs/scripts/firewall \
				/jffs/scripts/firewall-start \
				/jffs/scripts/services-stop \
				/jffs/scripts/service-event \
				/jffs/scripts/post-mount \
				/jffs/scripts/unmount || return 1
}

Clean_V8_WebUI_Files() {
	rm -rf "${skynetloc}/webui/stats" \
		"${skynetloc}/webui/hammerjs.js" \
		"${skynetloc}/webui/chartjs-plugin-zoom.js" \
		"${skynetloc}/webui/chart.js"
}

Enforce_Secure_Mode() {
	Is_Enabled "$securemode" || return 0
	securemodeplatform="$(uname -o)" || { Log error -s "Unable To Read Secure Mode Platform"; return 1; }
	securemodesshkey=""
	securemodesshvalue=""
	case "$securemodeplatform" in
		ASUSWRT-Merlin) securemodesshkey="sshd_enable"; securemodesshvalue="2" ;;
		ASUSWRT-Merlin-LTS) securemodesshkey="sshd_wan"; securemodesshvalue="0" ;;
	esac
	securemodesshold=""
	if [ -n "$securemodesshkey" ]; then
		securemodesshold="$(nvram get "$securemodesshkey")" || { Log error -s "Unable To Read SSH Configuration"; return 1; }
	fi
	securemodewebold="$(nvram get misc_http_x)" || { Log error -s "Unable To Read WebUI Configuration"; return 1; }
	[ "$securemodesshold" = "1" ] || [ "$securemodewebold" = "1" ] || return 0
	# Stage only WAN-management restrictions and commit once. On failure restore
	# the previous values; unrelated router configuration is never cleared.
	securemodestatus="0"
	if [ "$securemodesshold" = "1" ]; then
		nvram set "$securemodesshkey=$securemodesshvalue" || securemodestatus="1"
	fi
	if [ "$securemodewebold" = "1" ]; then
		nvram set misc_http_x="0" || securemodestatus="1"
	fi
	securemodecommitted="0"
	if [ "$securemodestatus" = "0" ]; then
		if nvram commit; then securemodecommitted="1"; else securemodestatus="2"; fi
	fi
	if [ "$securemodecommitted" != "1" ]; then
		if [ "$securemodesshold" = "1" ]; then
			nvram set "$securemodesshkey=$securemodesshold" || Log error -s "Unable To Restore SSH Configuration"
		fi
		if [ "$securemodewebold" = "1" ]; then
			nvram set "misc_http_x=$securemodewebold" || Log error -s "Unable To Restore WebUI Configuration"
		fi
		# A failed commit may have reached persistent storage before reporting an
		# error. Commit the restored values only when that write was attempted.
		if [ "$securemodestatus" = "2" ]; then
			nvram commit || Log error -s "Unable To Persist Restored WAN Management Configuration"
		fi
		Log error -s "Unable To Apply Secure Mode"
		return 1
	fi
	restartfirewall="1"
	[ "$securemodesshold" != "1" ] || Log error -s "Insecure Setting Detected - Disabling WAN SSH Access"
	[ "$securemodewebold" != "1" ] || Log error -s "Insecure Setting Detected - Disabling WAN GUI Access"
	return 0
}


Clean_Stale_Temp() {
	# A PID suffix identifies the owner. Only remove work belonging to a process
	# that no longer exists, so concurrent Skynet commands retain their files.
	for tempdir in /tmp/skynet/tmp.*; do
		[ -d "$tempdir" ] || continue
		temppid="${tempdir##*.}"
		[ "$temppid" = "$$" ] && continue
		[ -d "/proc/$temppid" ] || rm -rf "$tempdir"
	done
	if [ -n "$skynetloc" ]; then
		for tempfile in "${skynetloc}/lists/"*.tmp.* "${skynetloc}/lists/".*.tmp.* "${skynetloc}/lists/countries/.manifest.tmp."* "${skynetloc}/lists/rules/"*.tmp.* "${skynetloc}/lists/rules/".*.tmp.* "${skynetloc}/skynet.cfg.tmp."* "${skynetloc}/skynet.ipset.tmp."* "${skynetloc}/skynet.rules.tmp."* "${skynetloc}/events.log.tmp."* "${skynetloc}/events.log.compact."* "${skynetloc}/events.log.trim."* "${skynetloc}/webui/settings.js.tmp."* "${skynetloc}/webui/skynet.asp.tmp."* "${skynetloc}/webui/stats.js.tmp."* "$0.tmp."*; do
			[ -f "$tempfile" ] || continue
			temppid="${tempfile##*.}"
			[ "$temppid" = "$$" ] && continue
			[ -d "/proc/$temppid" ] || rm -f "$tempfile"
		done
	fi
	for tempfile in /jffs/scripts/firewall-start.tmp.* /jffs/scripts/services-stop.tmp.* /jffs/scripts/service-event.tmp.* /jffs/addons/shared-whitelists/shared-Skynet-whitelist.tmp.*; do
		[ -f "$tempfile" ] || continue
		temppid="${tempfile##*.}"
		[ "$temppid" = "$$" ] && continue
		[ -d "/proc/$temppid" ] || rm -f "$tempfile"
	done
	Prune_WebUI_Result_Cache || Log error "Unable To Prune Retained WebUI Responses"
}

############################
#- Firewall And IPSet Core -#
############################

Ensure_IPSet() {
	# Capacity is a creation attribute, not a schema change. Retain compatible
	# live sets; their next transactional replacement publishes the new capacity.
	if ensureipsetcreate="$(Read_IPSet_Schema "$1")"; then
		Expected_IPSet_Schema_Is_Valid "$1" "$ensureipsetcreate" && return 0
	else
		case "$1" in
			Skynet-Master|Skynet-MasterWL) ipset -q create "$1" list:set && return 0 ;;
			*) Create_Sized_IPSet "$1" "$1" "${2:-0}" && return 0 ;;
		esac
	fi
	Log error -s "Failed To Create IPSet ($1)"
	return 1
}

IPSet_Capacity() {
	# Counts are validated restore rows (an upper bound when owners overlap).
	# Keep established capacity floors, or allow 25% growth above larger inputs.
	case "$1" in
		Skynet-Blacklist) ipsetsizefloor="1048576" ;;
		Skynet-BlacklistDomains|Skynet-WhitelistDomains|Skynet-SharedWhitelist) ipsetsizefloor="524288" ;;
		Skynet-BlockedRanges|Skynet-Whitelist|Skynet-IOT|Skynet-UserBans|Skynet-UserWhitelist|Skynet-TemporaryBans) ipsetsizefloor="393216" ;;
		*) return 2 ;;
	esac
	printf '%s\n' "$2" | awk -v floor="$ipsetsizefloor" '
		NR != 1 || $0 !~ /^[0-9]+$/ || $0+0 > 3435973836 {bad=1; exit}
		{count=$0+0}
		END {
			if (bad || NR != 1) exit 1
			capacity=count+int((count+3)/4)
			if (capacity<floor) capacity=floor
			printf "%.0f\n",capacity
		}'
}

Create_Sized_IPSet() {
	# Profile names keep live and staging sets on the same schema.
	# This only creates an offline/new set. Callers retain their existing swaps
	# and rollback; no full or partially loaded set is silently accepted.
	ipsetcreatename="$1"
	ipsetcreateprofile="$2"
	ipsetsizemax="$(IPSet_Capacity "$ipsetcreateprofile" "$3")" || return 2
	case "$ipsetcreateprofile" in
		Skynet-Blacklist) set -- hash:ip comment ;;
		Skynet-BlacklistDomains|Skynet-WhitelistDomains|Skynet-SharedWhitelist) set -- hash:ip comment timeout 86400 ;;
		Skynet-BlockedRanges|Skynet-Whitelist|Skynet-IOT) set -- hash:net comment ;;
		Skynet-UserBans|Skynet-UserWhitelist) set -- hash:net ;;
		Skynet-TemporaryBans) set -- hash:net timeout 0 ;;
		*) return 2 ;;
	esac
	# Small initial tables grow naturally as entries arrive, avoiding large
	# up-front allocations for sparse or heavily overlapping input lists.
	if ipset -q create "$ipsetcreatename" "$@" hashsize 64 maxelem "$ipsetsizemax"; then return 0; fi
	Log error -s "Failed To Create IPSet ($ipsetcreatename, Capacity $ipsetsizemax)"
	return 1
}

Destroy_IPSets() {
	destroyipsetstatus="0"
	for destroyipset in "$@"; do
		if ! ipset -q destroy "$destroyipset" 2>/dev/null; then
			# Missing sets need no cleanup. A referenced or otherwise undeletable
			# live set must not be reported as successfully unloaded.
			destroyipsetnames="$(ipset -n list 2>/dev/null)" || { destroyipsetstatus="1"; continue; }
			if printf '%s\n' "$destroyipsetnames" | grep -qxF "$destroyipset"; then destroyipsetstatus="1"; fi
		fi
	done
	unset "destroyipset" "destroyipsetnames"
	return "$destroyipsetstatus"
}

Update_IPSet() {
	# The nofilter path delegates entry validation directly to IPSet.
	ipsetaction="$1"
	ipsetname="$2"
	ipsetentry="$3"
	ipsetcomment="$4"

	case "$ipsetaction" in
		add|del) ;;
		*) Log error -s "Invalid IPSet Action ($ipsetaction)"; return 1 ;;
	esac
	case "$ipsetname" in
		Skynet-Whitelist|Skynet-WhitelistDomains|Skynet-SharedWhitelist|Skynet-UserWhitelist|Skynet-Blacklist|Skynet-BlacklistDomains|Skynet-BlockedRanges|Skynet-UserBans|Skynet-TemporaryBans|Skynet-IOT|Skynet-Master|Skynet-MasterWL) ;;
		*) Log error -s "Invalid IPSet ($ipsetname)"; return 1 ;;
	esac
	if [ -z "$ipsetentry" ]; then
		Log error -s "IPSet Entry Can't Be Empty"
		return 1
	fi
	if ! Validate_IPSet_Comment "$ipsetcomment" 255; then
		Log error -s "IPSet Comment Contains Invalid Characters Or Is Too Long"
		return 1
	fi

	if [ "$ipsetaction" = "add" ] && [ -n "$ipsetcomment" ]; then
		ipset -q -! add "$ipsetname" "$ipsetentry" comment "$ipsetcomment" && return
	elif ipset -q -! "$ipsetaction" "$ipsetname" "$ipsetentry"; then
		return
	fi
	Log error -s "Failed To $ipsetaction $ipsetentry In $ipsetname"
	return 1
}

IP_Is_Whitelisted() {
	ipset -q test Skynet-Whitelist "$1" 2>/dev/null \
		|| ipset -q test Skynet-WhitelistDomains "$1" 2>/dev/null \
		|| ipset -q test Skynet-SharedWhitelist "$1" 2>/dev/null \
		|| ipset -q test Skynet-UserWhitelist "$1" 2>/dev/null
}

IP_Is_Banned() {
	for bancheckset in Skynet-Blacklist Skynet-BlockedRanges Skynet-BlacklistDomains \
		Skynet-UserBans Skynet-TemporaryBans; do
		ipset -q test "$bancheckset" "$1" 2>/dev/null && return 0
	done
	return 1
}

Ban_Value_Is_Covered() {
	# IPSet tests are sufficient for one address. A removed CIDR is reported as
	# covered only when another active range contains the complete network.
	case "$1" in
		ip) IP_Is_Banned "$2" ;;
		range)
			{ ipset save Skynet-BlockedRanges; ipset save Skynet-UserBans; ipset save Skynet-TemporaryBans; } 2>/dev/null | awk -v requested="$2" '
				function ip_number(value, octets) {
					split(value, octets, ".")
					return octets[1] * 16777216 + octets[2] * 65536 + octets[3] * 256 + octets[4]
				}
				function divisor(prefix, value, position) {
					value = 1
					for (position = prefix; position < 32; position++) value *= 2
					return value
				}
				BEGIN {
					split(requested, wanted, "/")
					wanted_prefix = wanted[2] + 0
					wanted_ip = ip_number(wanted[1])
				}
				$1 == "add" {
					split($3, candidate, "/")
					candidate_prefix = candidate[2] == "" ? 32 : candidate[2] + 0
					if (candidate_prefix <= wanted_prefix) {
						network_size = divisor(candidate_prefix)
						if (int(wanted_ip / network_size) == int(ip_number(candidate[1]) / network_size)) found = 1
					}
				}
				END {exit !found}
			'
		;;
		*) return 1 ;;
	esac
}

Get_IPSet_Entries() {
	awk -v setname="$1" -v comment="$2" '
		$1 == "add" && $2 == setname && $4 == "comment" {
			entrycomment = $0
			sub(/^[^"]*"/, "", entrycomment)
			sub(/"$/, "", entrycomment)
			if (index(entrycomment, comment)) print
		}
	' "$skynetipset"
}

Remove_IPSet_Entries() {
	ipsetremoveentries="$TMP_DIR/ipset-remove-entries.$$"
	ipsetremovefile="$TMP_DIR/ipset-remove.$$"
	ipsetremovesnapshot="$TMP_DIR/ipset-remove-snapshot.$$"
	if ! ipset save "$1" > "$ipsetremovesnapshot" 2>/dev/null \
		|| ! Get_IPSet_Entries "$1" "$2" > "$ipsetremoveentries" \
		|| ! awk '{ printf "del %s %s\n", $2, $3 }' "$ipsetremoveentries" > "$ipsetremovefile"; then
		rm -f "$ipsetremoveentries" "$ipsetremovefile" "$ipsetremovesnapshot"
		return 1
	fi
	if [ ! -s "$ipsetremovefile" ] || Apply_IPSet_File "$ipsetremovefile" "$ipsetremovesnapshot"; then
		rm -f "$ipsetremoveentries" "$ipsetremovefile" "$ipsetremovesnapshot"
		return 0
	fi
	rm -f "$ipsetremoveentries" "$ipsetremovefile" "$ipsetremovesnapshot"
	Log error -s "Failed To Remove $2 Entries From $1"
	return 1
}

Prepare_Automatic_Ban_Removal() {
	# Automatic address and range sets are one persistence unit. Build one strict
	# transaction so a failed member cannot leave only half the policy changed.
	automaticbanmode="$1"
	automaticbanmatch="$2"
	automaticbansnapshot="$TMP_DIR/automatic-bans-old.$$"
	automaticbanremove="$TMP_DIR/automatic-bans-remove.$$"
	{ ipset save Skynet-Blacklist && ipset save Skynet-BlockedRanges; } \
		> "$automaticbansnapshot" 2>/dev/null || return 1
	awk -v mode="$automaticbanmode" -v expected="$automaticbanmatch" '
		$1 == "add" {
			if (mode == "all") {print "del " $2 " " $3; next}
			position = index($0, "comment \"")
			if (!position) next
			comment = substr($0, position + 9)
			sub(/"$/, "", comment)
			if (index(comment, expected)) print "del " $2 " " $3
		}
	' "$automaticbansnapshot" > "$automaticbanremove" || return 1
}

Restore_Automatic_Bans() {
	automaticbanrestorestatus="0"
	Restore_IPSet_Snapshot Skynet-Blacklist "$automaticbansnapshot" || automaticbanrestorestatus="1"
	Restore_IPSet_Snapshot Skynet-BlockedRanges "$automaticbansnapshot" || automaticbanrestorestatus="1"
	return "$automaticbanrestorestatus"
}

Remove_Automatic_Bans() {
	Prepare_Automatic_Ban_Removal "$1" "$2" || return 1
	if [ -s "$automaticbanremove" ] && ! Apply_IPSet_File "$automaticbanremove" "$automaticbansnapshot"; then
		rm -f "$automaticbansnapshot" "$automaticbanremove"
		return 1
	fi
	if Save_IPSets; then
		rm -f "$automaticbansnapshot" "$automaticbanremove"
		return 0
	fi
	Restore_Automatic_Bans || Log error -s "Failed To Restore Automatic Bans"
	rm -f "$automaticbansnapshot" "$automaticbanremove"
	return 1
}

Clear_All_Bans() {
	# Base sources and logical owners commit together. The old registry and both
	# automatic sets remain available until the reduced snapshot is durable.
	allbanregistryold="$TMP_DIR/rules-all-old.$$"
	cp -f "$skynetrules" "$allbanregistryold" || return 1
	Stage_Rule_Registry_Clear ban
	allbanstatus="$?"
	if [ "$allbanstatus" != "0" ]; then rm -f "$allbanregistryold"; return "$allbanstatus"; fi
	allbanregistrycandidate="$rulestagefile"
	Prepare_Automatic_Ban_Removal all "" \
		|| { rm -f "$allbanregistryold" "$allbanregistrycandidate"; return 1; }
	if [ -s "$automaticbanremove" ] && ! Apply_IPSet_File "$automaticbanremove" "$automaticbansnapshot"; then
		rm -f "$allbanregistryold" "$allbanregistrycandidate" "$automaticbansnapshot" "$automaticbanremove"
		return 1
	fi
	if Apply_Complete_Rule_Registry_Candidate "$allbanregistrycandidate" remove; then
		if Save_IPSets; then
			rm -f "$allbanregistryold" "$automaticbansnapshot" "$automaticbanremove"
			return 0
		fi
	fi
	Restore_Automatic_Bans || Log error -s "Failed To Restore Automatic Bans"
	allbanregistryrestore="${skynetrules}.tmp.$$"
	if cp -f "$allbanregistryold" "$allbanregistryrestore"; then
		Apply_Complete_Rule_Registry_Candidate "$allbanregistryrestore" remove \
			|| Log error -s "Failed To Restore User Ban Registry"
	fi
	Save_IPSets || Log error -s "Failed To Persist Restored Ban Data"
	rm -f "$allbanregistryold" "$allbanregistrycandidate" "$allbanregistryrestore" \
		"$automaticbansnapshot" "$automaticbanremove"
	return 1
}

Delete_All_IPTables_Rules() {
	# Reconciliation removes every exact Skynet duplicate left by repeated Merlin
	# firewall events. The command fails normally when no matching rule remains.
	iptablescommand="$1"
	shift
	while "$iptablescommand" "$@" 2>/dev/null; do :; done
	unset "iptablescommand"
	return 0
}

Suppress_Firmware_Drop_Logging() {
	# Skynet owns packet logging while active. Remove only Merlin's known NEW
	# packet loggers (including the rate-limited variant), never its DROP verdict.
	Delete_All_IPTables_Rules iptables -D logdrop -m state --state NEW -j LOG --log-prefix "DROP " --log-tcp-sequence --log-tcp-options --log-ip-options
	Delete_All_IPTables_Rules ip6tables -D logdrop -m state --state NEW -j LOG --log-prefix "DROP " --log-tcp-sequence --log-tcp-options --log-ip-options
	Delete_All_IPTables_Rules iptables -D logdrop -m state --state NEW -m limit --limit 4/sec -j LOG --log-prefix "DROP " --log-tcp-sequence --log-tcp-options --log-ip-options
	Delete_All_IPTables_Rules ip6tables -D logdrop -m state --state NEW -m limit --limit 4/sec -j LOG --log-prefix "DROP " --log-tcp-sequence --log-tcp-options --log-ip-options
}

Delete_Skynet_Chain_Rules() {
	# Delete matching rules by descending line number so stale interface, port or
	# protocol variants cannot survive a configuration change.
	deleteruletable="$1"
	deleterulechain="$2"
	deleterulesignature="$3"
	deleteruleinventory="$TMP_DIR/iptables-chain.$$"
	deleterulematches="$TMP_DIR/iptables-matches.$$"
	deleterulefile="$TMP_DIR/iptables-delete.$$"
	if ! iptables -t "$deleteruletable" -vnL "$deleterulechain" --line-numbers > "$deleteruleinventory" 2>/dev/null; then
		# A repeated teardown may find a firmware chain already gone. Confirm
		# absence from a successful table query; never hide an inspection failure.
		deleterulestatus="1"
		if iptables -t "$deleteruletable" -S > "$deleteruleinventory" 2>/dev/null \
			&& awk '$1 == "-N" || $1 == "-P" {print $2}' "$deleteruleinventory" > "$deleterulematches"; then
			grep -qxF "$deleterulechain" "$deleterulematches" || case "$?" in 1) deleterulestatus="0" ;; esac
		fi
		rm -f "$deleteruleinventory" "$deleterulematches" "$deleterulefile"
		return "$deleterulestatus"
	fi
	if ! awk -v signature="$deleterulesignature" 'index($0, signature) {print $1}' \
			"$deleteruleinventory" > "$deleterulematches" \
		|| ! sort -rn "$deleterulematches" > "$deleterulefile"; then
		rm -f "$deleteruleinventory" "$deleterulematches" "$deleterulefile"
		return 1
	fi
	deleterulestatus="0"
	while IFS= read -r deleterulenumber; do
		case "$deleterulenumber" in ""|*[!0-9]*) deleterulestatus="1"; continue ;; esac
		iptables -t "$deleteruletable" -D "$deleterulechain" "$deleterulenumber" 2>/dev/null \
			|| deleterulestatus="1"
	done < "$deleterulefile"
	rm -f "$deleteruleinventory" "$deleterulematches" "$deleterulefile"
	return "$deleterulestatus"
}

Purge_Skynet_IPTables_Rules() {
	purgerulestatus="0"
	Delete_Skynet_Chain_Rules raw PREROUTING Skynet-Master || purgerulestatus="1"
	Delete_Skynet_Chain_Rules raw OUTPUT Skynet-Master || purgerulestatus="1"
	Delete_Skynet_Chain_Rules filter FORWARD Skynet-IOT || purgerulestatus="1"
	Delete_Skynet_Chain_Rules filter logdrop '[BLOCKED - INVALID]' || purgerulestatus="1"
	Delete_Skynet_Chain_Rules filter logdrop '[BLOCKED - FIREWALL]' || purgerulestatus="1"
	return "$purgerulestatus"
}

Unload_IPTables() {
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i "$iface" -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j DROP
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP
	Delete_All_IPTables_Rules iptables -t raw -D OUTPUT -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP
	return 0
}

Load_IPTables() {
	loadrulestatus="0"
	if [ "$(nvram get wgs_enable)" = "1" ]; then
		iptables -t raw -I PREROUTING -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP 2>/dev/null || loadrulestatus="1"
	fi
	if [ "$(nvram get vpn_server1_state)" != "0" ] || [ "$(nvram get vpn_server2_state)" != "0" ]; then
		iptables -t raw -I PREROUTING -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP 2>/dev/null || loadrulestatus="1"
	fi
	if [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "inbound" ]; then
		iptables -t raw -I PREROUTING -i "$iface" -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j DROP 2>/dev/null || loadrulestatus="1"
	fi
	if [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "outbound" ]; then
		iptables -t raw -I PREROUTING -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP 2>/dev/null || loadrulestatus="1"
		iptables -t raw -I OUTPUT -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP 2>/dev/null || loadrulestatus="1"
	fi
	if [ "$loadrulestatus" = "0" ]; then return 0; fi
	Unload_IPTables
	return 1
}

Unload_LogIPTables() {
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i "$iface" -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j LOG --log-prefix "[BLOCKED - INBOUND] "
	Delete_All_IPTables_Rules iptables -t raw -D PREROUTING -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "
	Delete_All_IPTables_Rules iptables -t raw -D OUTPUT -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "
	Delete_All_IPTables_Rules iptables -D logdrop -m state --state INVALID -j LOG --log-prefix "[BLOCKED - INVALID] "
	Delete_All_IPTables_Rules iptables -D logdrop -m state --state NEW -m limit --limit 4/sec --limit-burst 10 -j LOG --log-prefix "[BLOCKED - FIREWALL] "
	Delete_All_IPTables_Rules iptables -D FORWARD -i br+ ! -o br+ -m set --match-set Skynet-IOT src -j LOG --log-prefix "[BLOCKED - IOT] "
	return 0
}

Load_LogIPTables() {
	loadlogstatus="0"
	Suppress_Firmware_Drop_Logging
	Time_Is_Ready || return 0
	if Is_Enabled "$logmode" && Time_Is_Ready; then
		if [ "$(nvram get wgs_enable)" = "1" ]; then
			pos1="$(iptables --line -vnL PREROUTING -t raw | grep -F "Skynet-Master dst" | grep -F "DROP" | grep -F "wgs" | awk '{print $1}')"
			iptables -t raw -I PREROUTING "$pos1" -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] " 2>/dev/null || loadlogstatus="1"
		fi
		if [ "$(nvram get vpn_server1_state)" != "0" ] || [ "$(nvram get vpn_server2_state)" != "0" ]; then
			pos2="$(iptables --line -vnL PREROUTING -t raw | grep -F "Skynet-Master dst" | grep -F "DROP" | grep -F "tun" | awk '{print $1}')"
			iptables -t raw -I PREROUTING "$pos2" -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] " 2>/dev/null || loadlogstatus="1"
		fi
		if [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "inbound" ]; then
			pos3="$(iptables --line -nL PREROUTING -t raw | grep -F "Skynet-Master src" | grep -F "DROP" | awk '{print $1}')"
			iptables -t raw -I PREROUTING "$pos3" -i "$iface" -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j LOG --log-prefix "[BLOCKED - INBOUND] " 2>/dev/null || loadlogstatus="1"
		fi
		if [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "outbound" ]; then
			pos4="$(iptables --line -vnL PREROUTING -t raw | grep -F "Skynet-Master dst" | grep -F "DROP" | grep -vF "tun" | grep -vF "wgs" | awk '{print $1}')"
			iptables -t raw -I PREROUTING "$pos4" -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] " 2>/dev/null || loadlogstatus="1"
			pos5="$(iptables --line -nL OUTPUT -t raw | grep -F "Skynet-Master dst" | grep -F "DROP" | awk '{print $1}')"
			iptables -t raw -I OUTPUT "$pos5" -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] " 2>/dev/null || loadlogstatus="1"
		fi
		if { [ "$(nvram get fw_log_x)" = "drop" ] || [ "$(nvram get fw_log_x)" = "both" ]; } && Is_Enabled "$loginvalid"; then
			# Native INPUT/FORWARD rules decide which INVALID packets reach logdrop.
			# Only log here; preserve native exceptions and the final DROP verdict.
			# Match the target column, not Merlin's preceding LOG prefix "DROP".
			pos6="$(iptables --line -nL logdrop | awk '$2 == "DROP" {print $1; exit}')"
			iptables -I logdrop "$pos6" -m state --state INVALID -j LOG --log-prefix "[BLOCKED - INVALID] " 2>/dev/null || loadlogstatus="1"
		fi
		if Is_Enabled "$logfirewall"; then
			# Record only NEW packets already rejected by the native firewall. The
			# shared limit bounds log volume; counters represent logged packets.
			pos6="$(iptables --line -nL logdrop | awk '$2 == "DROP" {print $1; exit}')"
			iptables -I logdrop "$pos6" -m state --state NEW -m limit --limit 4/sec --limit-burst 10 -j LOG --log-prefix "[BLOCKED - FIREWALL] " 2>/dev/null || loadlogstatus="1"
		fi
		if Is_Enabled "$iotblocked" && Is_Enabled "$iotlogging"; then
			pos7="$(iptables --line -nL FORWARD | grep -F "Skynet-IOT" | grep -F "DROP" | awk '{print $1}')"
			iptables -I FORWARD "$pos7" -i br+ ! -o br+ -m set --match-set Skynet-IOT src -j LOG --log-prefix "[BLOCKED - IOT] " 2>/dev/null || loadlogstatus="1"
		fi
	fi
	if [ "$loadlogstatus" = "0" ]; then return 0; fi
	Unload_LogIPTables
	return 1
}

Update_IOT_Rule() {
	# Adds are idempotent. Deletes remove every duplicate left by older releases
	# or interrupted firewall reloads.
	iotruleaction="$1"
	shift
	case "$iotruleaction" in
		add)
			iptables -C "$@" 2>/dev/null || iptables -I "$@" 2>/dev/null
		;;
		del)
			while iptables -C "$@" 2>/dev/null; do
				iptables -D "$@" 2>/dev/null || return 1
			done
		;;
		*) return 1 ;;
	esac
}

Apply_IOT_Rule() {
	# Missing rules are expected while unloading, but are recorded so callers
	# can decide whether the previous layout was fully removed.
	Update_IOT_Rule "$@" && return 0
	if [ "$iotrulesaction" = "del" ]; then
		iotrulesstatus="1"
		return 0
	fi
	return 1
}

Apply_IOT_Rules() {
	# iptables -I reverses insertion order: install DROP first, then exceptions,
	# leaving VPN and allowed-port rules above the final DROP rule. LAN bridge
	# traffic continues through Merlin's own access controls without an ACCEPT.
	iotrulesaction="$1"
	iotrulesstatus="0"
	case "$iotports" in
		"") iotportmode="default"; iotportcsv="123" ;;
		none) iotportmode="none"; iotportcsv="" ;;
		*) iotportmode="custom"; iotportcsv="$(List_To_CSV "$iotports")" ;;
	esac

	Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ ! -o br+ -m set --match-set Skynet-IOT src -j DROP || return 1
	if [ "$iotrulesaction" = "del" ] || [ "$(nvram get vpn_server1_state)" != "0" ] || [ "$(nvram get vpn_server2_state)" != "0" ]; then
		Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ -m set --match-set Skynet-IOT src -o tun2+ -j ACCEPT || return 1
	fi
	if [ "$iotrulesaction" = "del" ] || [ "$(nvram get wgs_enable)" = "1" ]; then
		Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ -m set --match-set Skynet-IOT src -o wgs+ -j ACCEPT || return 1
	fi
	if [ "$iotportmode" = "custom" ]; then
		if [ "$iotproto" = "all" ] || [ "$iotproto" = "udp" ]; then
			Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ -m set --match-set Skynet-IOT src -o "$iface" -p udp -m udp -m multiport --dports "$iotportcsv" -j ACCEPT || return 1
		fi
		if [ "$iotproto" = "all" ] || [ "$iotproto" = "tcp" ]; then
			Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ -m set --match-set Skynet-IOT src -o "$iface" -p tcp -m tcp -m multiport --dports "$iotportcsv" -j ACCEPT || return 1
		fi
	elif [ "$iotportmode" = "default" ]; then
		# UDP/123 keeps isolated device clocks synchronized. Correct time is needed
		# for certificates, secure connections and scheduled device activity.
		Apply_IOT_Rule "$iotrulesaction" FORWARD -i br+ -m set --match-set Skynet-IOT src -o "$iface" -p udp -m udp --dport 123 -j ACCEPT || return 1
	fi
	return "$iotrulesstatus"
}

Unload_IOT_Rules() {
	Delete_Skynet_Chain_Rules filter FORWARD Skynet-IOT
}

Load_IOT_Rules() {
	Is_Enabled "$iotblocked" || return 0
	if Apply_IOT_Rules add; then
		return 0
	fi
	Apply_IOT_Rules del 2>/dev/null
	return 1
}

Unload_Skynet_Firewall_Rules() {
	# Lifecycle commands hold the state lock before calling this helper. The short
	# firewall lock prevents a simultaneous Merlin event from rebuilding the rules.
	Acquire_Firewall_Lock || return 1
	unloadrulesstatus="0"
	# Use the current inventory, including duplicates and rules bound to old
	# interfaces. Exact-rule deletion loops cannot distinguish failure from absence.
	Purge_Skynet_IPTables_Rules || unloadrulesstatus="1"
	Release_Firewall_Lock
	return "$unloadrulesstatus"
}

Revalidate_IOT_Connections() {
	# Retire only selected devices' source-NAT connections after a
	# policy change. This evicts established accelerated WAN sessions while local
	# connections remain intact. Allowed WAN services reconnect normally.
	Is_Enabled "$iotblocked" || return 0
	iotflowentries="${1:-}"
	if [ "$#" -eq 0 ]; then
		iotflowsnapshot="$TMP_DIR/iot-flows.$$"
		if ! ipset save Skynet-IOT > "$iotflowsnapshot" 2>/dev/null; then rm -f "$iotflowsnapshot"; return 1; fi
		iotflowentries="$(awk '$1 == "add" {print $3}' "$iotflowsnapshot")" \
			|| { rm -f "$iotflowsnapshot"; return 1; }
		rm -f "$iotflowsnapshot"
	fi
	[ -n "$iotflowentries" ] || return 0
	for iotflowentry in $iotflowentries; do
		printf '%s\n' "$iotflowentry" | Is_IPRange || return 1
	done
	if ! type conntrack >/dev/null 2>&1; then
		Log error -s "Unable To Revalidate IoT WAN Connections - Native Conntrack Unavailable"
		return 1
	fi
	for iotflowentry in $iotflowentries; do
		if iotflowresult="$(LC_ALL=C conntrack -D -f ipv4 -s "$iotflowentry" --src-nat 2>&1 >/dev/null)"; then continue
		else iotflowstatus="$?"; fi
		# conntrack returns 1 when no matching sessions exist. Accept only its
		# complete single-line zero-entry summary, never a separate error message.
		case "$iotflowresult" in
			*'
'*) ;;
			'conntrack v'*' (conntrack-tools): 0 flow entries have been deleted.')
				[ "$iotflowstatus" = "1" ] && continue
			;;
		esac
		Log error -s "Failed To Revalidate IoT WAN Connections ($iotflowentry)"
		return 1
	done
	return 0
}

Set_IOT_Blocking() {
	# Rule replacement is transactional. Restore the saved switch and rule set
	# if the new layout cannot be installed.
	[ "$1" = "$iotblocked" ] && return 0
	iotoldblocked="$iotblocked"
	Refresh_History
	Acquire_Firewall_Lock || return 1
	Unload_LogIPTables
	if ! Unload_IOT_Rules; then
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Release_Firewall_Lock
		return 1
	fi
	iotblocked="$1"
	if ! Load_IOT_Rules; then
		Unload_IOT_Rules
		iotblocked="$iotoldblocked"
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Log error -s "Failed To Update IoT Firewall Rules - Previous Rules Restored"
		Release_Firewall_Lock
		return 1
	fi
	if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Revalidate_IOT_Connections || ! Write_Config; then
		Unload_LogIPTables
		Unload_IOT_Rules 2>/dev/null
		iotblocked="$iotoldblocked"
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Log error -s "Failed To Update IoT Enforcement - Previous Rules Restored"
		Release_Firewall_Lock
		return 1
	fi
	Release_Firewall_Lock
	nocfg="1"
	return 0
}

Set_IOT_Rule_Options() {
	# Ports are stored as a space-separated list and converted to the comma form
	# required by iptables multiport only while constructing rules.
	iotnewports="$1"
	iotnewproto="$2"
	[ "$iotnewports:$iotnewproto" = "$iotports:$iotproto" ] && return 0
	iotoldports="$iotports"
	iotoldproto="$iotproto"
	Refresh_History
	Acquire_Firewall_Lock || return 1
	Unload_LogIPTables
	if ! Unload_IOT_Rules; then
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Release_Firewall_Lock
		return 1
	fi
	iotports="$iotnewports"
	iotproto="$iotnewproto"
	if ! Load_IOT_Rules; then
		Unload_IOT_Rules
		iotports="$iotoldports"
		iotproto="$iotoldproto"
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Log error -s "Failed To Update IoT Rule Options - Previous Rules Restored"
		Release_Firewall_Lock
		return 1
	fi
	if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Revalidate_IOT_Connections || ! Write_Config; then
		Unload_LogIPTables
		Unload_IOT_Rules 2>/dev/null
		iotports="$iotoldports"
		iotproto="$iotoldproto"
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
		Log error -s "Failed To Update IoT Enforcement - Previous Rules Restored"
		Release_Firewall_Lock
		return 1
	fi
	Release_Firewall_Lock
	nocfg="1"
	return 0
}

Check_IPSets() {
	# Failure numbers are stable diagnostic identifiers shared with debug info.
	fail="$(ipset -n list 2>/dev/null | awk '
		$0 == "Skynet-MasterWL" { found1 = 1 }
		$0 == "Skynet-Blacklist" { found2 = 1 }
		$0 == "Skynet-BlockedRanges" { found3 = 1 }
		$0 == "Skynet-Master" { found4 = 1 }
		$0 == "Skynet-IOT" { found5 = 1 }
		$0 == "Skynet-Whitelist" { found6 = 1 }
		$0 == "Skynet-WhitelistDomains" { found7 = 1 }
		$0 == "Skynet-BlacklistDomains" { found8 = 1 }
		$0 == "Skynet-UserBans" { found9 = 1 }
		$0 == "Skynet-TemporaryBans" { found10 = 1 }
		$0 == "Skynet-UserWhitelist" { found11 = 1 }
		$0 == "Skynet-SharedWhitelist" { found12 = 1 }
		END {
			if (!found1) printf "#1 "
			if (!found2) printf "#2 "
			if (!found3) printf "#3 "
			if (!found4) printf "#4 "
			if (!found5) printf "#5 "
			if (!found6) printf "#6 "
			if (!found7) printf "#7 "
			if (!found8) printf "#8 "
			if (!found9) printf "#9 "
			if (!found10) printf "#10 "
			if (!found11) printf "#11 "
			if (!found12) printf "#12 "
		}
	')"
	[ -z "$fail" ] || return 1
	for checkset in Skynet-Blacklist Skynet-BlockedRanges Skynet-Whitelist Skynet-IOT \
		Skynet-BlacklistDomains Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-UserBans Skynet-UserWhitelist \
		Skynet-TemporaryBans Skynet-Master Skynet-MasterWL; do
		Expected_IPSet_Schema_Is_Valid "$checkset" || { fail="#schema:$checkset "; return 1; }
	done
	for checkset in Skynet-Blacklist Skynet-BlockedRanges Skynet-BlacklistDomains Skynet-UserBans Skynet-TemporaryBans; do
		ipset -q test Skynet-Master "$checkset" || { fail="#master:$checkset "; return 1; }
	done
	for checkset in Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-UserWhitelist; do
		ipset -q test Skynet-MasterWL "$checkset" || { fail="#master:$checkset "; return 1; }
	done
	return 0
}

Check_Applied_Firewall_Rules() {
	# Command exit codes alone cannot prove that stale or duplicate rules were
	# removed. Verify the resulting policy before committing its configuration.
	Check_IPTables && return 0
	Log error -s "Applied Firewall Rules Failed Verification ($fail)"
	return 1
}

Check_Expected_IPTables_Rule() {
	# Stage exact serialized rules for one comparison against both table dumps.
	checkexpectedrules="${checkexpectedrules}${checkexpectedrules:+
}$1	$2	$3	$4"
}

Check_IPTables() {
	# Compare the exact iptables-save representation so similarly named rules
	# from another addon cannot satisfy Skynet integrity checks.
	fail=""
	checkexpectedrules=""
	checkrawrules="$TMP_DIR/iptables.raw"
	checkfilterrules="$TMP_DIR/iptables.filter"
	checkwgs="$(nvram get wgs_enable)"
	checkvpn1="$(nvram get vpn_server1_state)"
	checkvpn2="$(nvram get vpn_server2_state)"
	checkfwlog="$(nvram get fw_log_x)"
	if ! iptables-save -t raw > "$checkrawrules" 2>/dev/null \
		|| ! iptables-save -t filter > "$checkfilterrules" 2>/dev/null; then
		rm -f "$checkrawrules" "$checkfilterrules"
		fail="#iptables-save "
		return 1
	fi
	checkrawduplicates=""

	checkwgsexpected="0"; [ "$checkwgs" = "1" ] && checkwgsexpected="1"
	checkvpnexpected="0"; { [ "$checkvpn1" != "0" ] || [ "$checkvpn2" != "0" ]; } && checkvpnexpected="1"
	checkinboundexpected="0"; { [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "inbound" ]; } && checkinboundexpected="1"
	checkoutboundexpected="0"; { [ "$filtertraffic" = "all" ] || [ "$filtertraffic" = "outbound" ]; } && checkoutboundexpected="1"
	checkiotexpected="0"; Is_Enabled "$iotblocked" && checkiotexpected="1"
	checklogexpected="0"; Is_Enabled "$logmode" && Time_Is_Ready && checklogexpected="1"

	Check_Expected_IPTables_Rule "$checkrawrules" 6 "$checkwgsexpected" '-A PREROUTING -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP'
	Check_Expected_IPTables_Rule "$checkrawrules" 7 "$checkvpnexpected" '-A PREROUTING -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP'
	Check_Expected_IPTables_Rule "$checkrawrules" 8 "$checkinboundexpected" "-A PREROUTING -i $iface -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j DROP"
	Check_Expected_IPTables_Rule "$checkrawrules" 9 "$checkoutboundexpected" '-A PREROUTING -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP'
	Check_Expected_IPTables_Rule "$checkrawrules" 10 "$checkoutboundexpected" '-A OUTPUT -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j DROP'

	checkiotwgs="0"; [ "$checkiotexpected:$checkwgsexpected" = "1:1" ] && checkiotwgs="1"
	checkiotvpn="0"; [ "$checkiotexpected:$checkvpnexpected" = "1:1" ] && checkiotvpn="1"
	Check_Expected_IPTables_Rule "$checkfilterrules" 11 "$checkiotwgs" '-A FORWARD -i br+ -o wgs+ -m set --match-set Skynet-IOT src -j ACCEPT'
	Check_Expected_IPTables_Rule "$checkfilterrules" 12 "$checkiotvpn" '-A FORWARD -i br+ -o tun2+ -m set --match-set Skynet-IOT src -j ACCEPT'
	Check_Expected_IPTables_Rule "$checkfilterrules" 13 "$checkiotexpected" '-A FORWARD -i br+ ! -o br+ -m set --match-set Skynet-IOT src -j DROP'
	checkiotudp="0"; checkiottcp="0"; checkiotntp="0"; checkiotports=""
	if [ "$checkiotexpected" = "1" ]; then
		case "$iotports" in
			"") checkiotntp="1" ;;
			none) ;;
			*)
				checkiotports="$(List_To_CSV "$iotports")"
				{ [ "$iotproto" = "all" ] || [ "$iotproto" = "udp" ]; } && checkiotudp="1"
				{ [ "$iotproto" = "all" ] || [ "$iotproto" = "tcp" ]; } && checkiottcp="1"
			;;
		esac
	fi
	Check_Expected_IPTables_Rule "$checkfilterrules" 14 "$checkiotudp" "-A FORWARD -i br+ -o $iface -p udp -m set --match-set Skynet-IOT src -m udp -m multiport --dports $checkiotports -j ACCEPT"
	Check_Expected_IPTables_Rule "$checkfilterrules" 15 "$checkiottcp" "-A FORWARD -i br+ -o $iface -p tcp -m set --match-set Skynet-IOT src -m tcp -m multiport --dports $checkiotports -j ACCEPT"
	Check_Expected_IPTables_Rule "$checkfilterrules" 16 "$checkiotntp" "-A FORWARD -i br+ -o $iface -p udp -m set --match-set Skynet-IOT src -m udp --dport 123 -j ACCEPT"

	checklogvpn="0"; [ "$checklogexpected:$checkvpnexpected" = "1:1" ] && checklogvpn="1"
	checklogwgs="0"; [ "$checklogexpected:$checkwgsexpected" = "1:1" ] && checklogwgs="1"
	checklogiot="0"; if [ "$checklogexpected:$checkiotexpected" = "1:1" ] && Is_Enabled "$iotlogging"; then checklogiot="1"; fi
	checkloginbound="0"; [ "$checklogexpected:$checkinboundexpected" = "1:1" ] && checkloginbound="1"
	checkoutboundlog="0"; [ "$checklogexpected:$checkoutboundexpected" = "1:1" ] && checkoutboundlog="1"
	checklogfirewall="0"; if [ "$checklogexpected" = "1" ] && Is_Enabled "$logfirewall"; then checklogfirewall="1"; fi
	checkloginvalid="0"; if [ "$checklogexpected" = "1" ] && { [ "$checkfwlog" = "drop" ] || [ "$checkfwlog" = "both" ]; } && Is_Enabled "$loginvalid"; then checkloginvalid="1"; fi
	Check_Expected_IPTables_Rule "$checkrawrules" 18 "$checklogvpn" '-A PREROUTING -i tun2+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "'
	Check_Expected_IPTables_Rule "$checkrawrules" 19 "$checklogwgs" '-A PREROUTING -i wgs+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "'
	Check_Expected_IPTables_Rule "$checkfilterrules" 20 "$checklogiot" '-A FORWARD -i br+ ! -o br+ -m set --match-set Skynet-IOT src -j LOG --log-prefix "[BLOCKED - IOT] "'
	Check_Expected_IPTables_Rule "$checkrawrules" 21 "$checkloginbound" "-A PREROUTING -i $iface -m set ! --match-set Skynet-MasterWL src -m set --match-set Skynet-Master src -j LOG --log-prefix \"[BLOCKED - INBOUND] \""
	Check_Expected_IPTables_Rule "$checkrawrules" 22 "$checkoutboundlog" '-A PREROUTING -i br+ -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "'
	Check_Expected_IPTables_Rule "$checkrawrules" 23 "$checkoutboundlog" '-A OUTPUT -m set ! --match-set Skynet-MasterWL dst -m set --match-set Skynet-Master dst -j LOG --log-prefix "[BLOCKED - OUTBOUND] "'
	Check_Expected_IPTables_Rule "$checkfilterrules" 24 "$checkloginvalid" '-A logdrop -m state --state INVALID -j LOG --log-prefix "[BLOCKED - INVALID] "'
	Check_Expected_IPTables_Rule "$checkfilterrules" 28 "$checklogfirewall" '-A logdrop -m state --state NEW -m limit --limit 4/sec --limit-burst 10 -j LOG --log-prefix "[BLOCKED - FIREWALL] "'

	checkrawexpected="$((checkwgsexpected + checkvpnexpected + checkinboundexpected + checkoutboundexpected + checkoutboundexpected \
		+ checklogwgs + checklogvpn + checkloginbound + checkoutboundlog + checkoutboundlog))"
	checkiotexpectedtotal="$((checkiotwgs + checkiotvpn + checkiotexpected + checkiotudp + checkiottcp + checkiotntp + checklogiot))"
	fail="$(printf '%s\n' "$checkexpectedrules" | awk -F '\t' -v raw="$checkrawrules" \
		-v expectedraw="$checkrawexpected" -v expectediot="$checkiotexpectedtotal" -v expectedinvalid="$checkloginvalid" -v expectedfirewall="$checklogfirewall" '
		FILENAME != "-" {
			if (FILENAME != raw && $0 == "-A logdrop -j DROP") nativedrop=FNR
			if (index($0, "Skynet-Master") || index($0, "Skynet-IOT") || index($0, "[BLOCKED -")) {
				if (seen[FILENAME, $0]++) duplicate=1
				position[FILENAME, $0]=FNR
				if (index($0, "Skynet-IOT")) {
					if ($0 ~ / -j DROP$/) iotdrop=FNR
					if ($0 ~ / -j LOG /) iotlog=FNR
				}
				if (FILENAME == raw && index($0, "Skynet-Master")) rawcount++
				if (FILENAME != raw && index($0, "Skynet-IOT")) iotcount++
				if (FILENAME != raw && index($0, "[BLOCKED - INVALID]")) {invalidcount++; invalidpos=FNR}
				if (FILENAME != raw && index($0, "[BLOCKED - FIREWALL]")) {firewallcount++; firewallpos=FNR}
			}
			next
		}
		{
			if (seen[$1, $4] + 0 != $3) printf "#%s ", $2
			if ($3 != 1) next
			if (index($4, " -j LOG ")) {
				drop=$4; sub(/ -j LOG .*/, " -j DROP", drop)
				if (position[$1, drop] && position[$1, $4] >= position[$1, drop]) printf "#order:%s ", $2
			}
			if (index($4, "Skynet-IOT") && $4 ~ / -j ACCEPT$/ \
				&& (position[$1, $4] >= iotdrop || (iotlog && position[$1, $4] >= iotlog))) printf "#order:%s ", $2
		}
		END {
			if (rawcount + 0 != expectedraw) printf "#25 "
			if (iotcount + 0 != expectediot) printf "#26 "
			if (invalidcount + 0 != expectedinvalid) printf "#27 "
			if (firewallcount + 0 != expectedfirewall) printf "#29 "
			if ((invalidcount || firewallcount) && (!nativedrop || invalidpos >= nativedrop || firewallpos >= nativedrop)) printf "#order:logdrop "
			if (duplicate) printf "#duplicate "
		}' "$checkrawrules" "$checkfilterrules" -)" || fail="#iptables-check "
	if [ "$1" = "duplicates" ]; then
		case "$fail" in *'#duplicate '*) checkrawduplicates="1" ;; *) checkrawduplicates="0" ;; esac
	fi
	unset checkexpectedrules

	rm -f "$checkrawrules" "$checkfilterrules"
	[ -z "$fail" ]
}

Read_IPSet_Schema() {
	# Terse headers describe the schema without dumping every live member.
	ipset list -t "$1" 2>/dev/null | awk -v name="$1" '
		/^Type: / { type = $2 }
		/^Header: / { sub(/^Header: /, ""); header = $0 }
		END { if (type == "") exit 1; print "create " name " " type " " header }'
}

Expected_IPSet_Schema_Is_Valid() {
	expectedset="$1"
	expectedcreate="${2:-}"
	if [ -z "$expectedcreate" ]; then
		expectedcreate="$(Read_IPSet_Schema "$expectedset")" || return 1
	fi
	expectedpadded=" $expectedcreate "
	case "$expectedset:$expectedcreate" in
		Skynet-Whitelist:"create Skynet-Whitelist hash:net "*|Skynet-BlockedRanges:"create Skynet-BlockedRanges hash:net "*|Skynet-IOT:"create Skynet-IOT hash:net "*)
			case "$expectedpadded" in *" comment "*) ;; *) return 1 ;; esac
			case "$expectedpadded" in *" timeout "*) return 1 ;; esac
		;;
		Skynet-Blacklist:"create Skynet-Blacklist hash:ip "*)
			case "$expectedpadded" in *" comment "*) ;; *) return 1 ;; esac
			case "$expectedpadded" in *" timeout "*) return 1 ;; esac
		;;
		Skynet-SharedWhitelist:"create Skynet-SharedWhitelist hash:ip "*|Skynet-WhitelistDomains:"create Skynet-WhitelistDomains hash:ip "*|Skynet-BlacklistDomains:"create Skynet-BlacklistDomains hash:ip "*)
			case "$expectedpadded" in *" comment "*) ;; *) return 1 ;; esac
			case "$expectedpadded" in *" timeout 86400 "*) ;; *) return 1 ;; esac
		;;
		Skynet-Master:"create Skynet-Master list:set "*|Skynet-MasterWL:"create Skynet-MasterWL list:set "*) ;;
		Skynet-UserBans:*|Skynet-UserWhitelist:*) Compiled_IPSet_Schema_Is_Valid "$expectedset" permanent "$expectedcreate" || return 1 ;;
		Skynet-TemporaryBans:*) Compiled_IPSet_Schema_Is_Valid "$expectedset" temporary "$expectedcreate" || return 1 ;;
		*) return 1 ;;
	esac
	case "$expectedpadded" in *" counters "*|*" skbinfo "*) return 1 ;; esac
	return 0
}

Existing_IPSet_Schemas_Are_Compatible() {
	existingipsetnames="$(ipset -n list 2>/dev/null)" || return 1
	for expectedset in Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-Blacklist Skynet-BlacklistDomains \
		Skynet-BlockedRanges Skynet-Master Skynet-MasterWL Skynet-IOT \
		Skynet-UserBans Skynet-TemporaryBans Skynet-UserWhitelist; do
		printf '%s\n' "$existingipsetnames" | grep -qxF "$expectedset" || continue
		Expected_IPSet_Schema_Is_Valid "$expectedset" || return 1
	done
}

Create_IPSet_Topology() {
	# Saved headers may contain older capacities. Size missing base sets from the
	# saved members, then restore entries without replaying obsolete create lines.
	topologycounts=""
	if [ -f "$skynetipset" ]; then
		topologycounts="$(awk '$1 == "add" {count[$2]++} END {for (name in count) print name, count[name]}' "$skynetipset")" || return 1
	fi
	for topologyset in Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-Blacklist Skynet-BlacklistDomains \
		Skynet-BlockedRanges Skynet-Master Skynet-MasterWL Skynet-IOT; do
		topologycount="$(printf '%s\n' "$topologycounts" | awk -v name="$topologyset" '$1 == name {print $2; exit}')"
		Ensure_IPSet "$topologyset" "${topologycount:-0}" || return 1
	done
	unset "topologycounts" "topologycount" "topologyset"
	Ensure_User_IPSets || return 1
	Update_IPSet add Skynet-Master Skynet-Blacklist || return 1
	Update_IPSet add Skynet-Master Skynet-BlacklistDomains || return 1
	Update_IPSet add Skynet-Master Skynet-BlockedRanges || return 1
	Update_IPSet add Skynet-MasterWL Skynet-Whitelist || return 1
	Update_IPSet add Skynet-MasterWL Skynet-WhitelistDomains || return 1
	Update_IPSet add Skynet-MasterWL Skynet-SharedWhitelist || return 1
}

Restore_Previous_IPSet_Topology() {
	Unload_IPSets
	if [ -s "$topologysnapshot" ]; then
		ipset restore -! < "$topologysnapshot" 2>/dev/null || return 1
	fi
	Purge_Skynet_IPTables_Rules
	Load_IPTables && Load_IOT_Rules && Load_LogIPTables
}

Rebuild_IPSet_Topology() {
	# Repair incompatible live sets without losing current base entries. Preserve
	# the topology in RAM, rebuild the current sets, then restore only authoritative
	# base members; compiled and domain sets are populated from R2 immediately after.
	topologysnapshot="$TMP_DIR/ipset-topology-old.$$"
	topologyrestore="$TMP_DIR/ipset-topology-base.$$"
	topologysetnames="$(ipset -n list 2>/dev/null)" || return 1
	true > "$topologysnapshot" || return 1
	for topologyset in Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-Blacklist Skynet-BlacklistDomains \
		Skynet-BlockedRanges Skynet-IOT Skynet-UserBans Skynet-TemporaryBans Skynet-UserWhitelist \
		Skynet-Master Skynet-MasterWL; do
		printf '%s\n' "$topologysetnames" | grep -qxF "$topologyset" || continue
		ipset save "$topologyset" >> "$topologysnapshot" 2>/dev/null || return 1
	done
	awk '$1 == "add" && ($2 == "Skynet-Whitelist" || $2 == "Skynet-Blacklist" || $2 == "Skynet-BlockedRanges" || $2 == "Skynet-IOT" || $2 == "Skynet-SharedWhitelist")' \
		"$topologysnapshot" > "$topologyrestore" || return 1

	Acquire_Firewall_Lock || return 1
	Purge_Skynet_IPTables_Rules || { Release_Firewall_Lock; return 1; }
	Unload_IPSets
	if ! Create_IPSet_Topology \
		|| { [ -s "$topologyrestore" ] && ! ipset restore -! < "$topologyrestore" 2>/dev/null; }; then
		Restore_Previous_IPSet_Topology || Log error -s "Failed To Restore Previous IPSet Topology"
		Release_Firewall_Lock
		return 1
	fi
	Release_Firewall_Lock
	return 0
}

Ensure_IPSet_Topology() {
	if ! Existing_IPSet_Schemas_Are_Compatible; then
		Log info -s "Updating IPSet Schema"
		Rebuild_IPSet_Topology || return 1
	fi
	Create_IPSet_Topology
}

Restore_Skynet_IPTables_Rules() {
	restorerulesstatus="0"
	for restorerulestable in raw filter; do
		if ! iptables-save -t "$restorerulestable" > "$TMP_DIR/firewall-current" 2>/dev/null \
			|| ! awk -v table="$restorerulestable" '
			function owned() {
				return (table == "raw" && ($2 == "PREROUTING" || $2 == "OUTPUT") && index($0, "Skynet-Master")) ||
					(table == "filter" && (($2 == "FORWARD" && index($0, "Skynet-IOT")) ||
					($2 == "logdrop" && (index($0, "[BLOCKED - INVALID]") || index($0, "[BLOCKED - FIREWALL]")))))
			}
			BEGIN { print "*" table }
			$1 == "-A" {
				position[FILENAME, $2]++
				if (!owned()) next
				if (FILENAME == ARGV[1]) sub(/^-A /, "-D ")
				else sub(/^-A [^ ]+ /, "-I " $2 " " position[FILENAME, $2] " ")
				print
			}
			END { print "COMMIT" }
		' "$TMP_DIR/firewall-current" "$TMP_DIR/firewall-old.$restorerulestable" > "$TMP_DIR/firewall-restore" \
			|| ! iptables-restore --noflush < "$TMP_DIR/firewall-restore"; then
			restorerulesstatus="1"
		fi
	done
	return "$restorerulesstatus"
}

Reconcile_Firewall_Rules() {
	# Merlin has already rebuilt its base firewall. Serialize only the short rule
	# inspection and repair; no state, network or presentation work occurs here.
	Acquire_Firewall_Lock || { Log error -s "Failed To Acquire Firewall Lock"; return 1; }
	# Firmware loggers can return even when all Skynet rules remain intact.
	Suppress_Firmware_Drop_Logging
	if Check_IPTables; then
		Release_Firewall_Lock
		return 0
	fi
	# Keep the previous layout; rollback replaces only Skynet rules, never Merlin's tables.
	if ! iptables-save -t raw > "$TMP_DIR/firewall-old.raw" 2>/dev/null \
		|| ! iptables-save -t filter > "$TMP_DIR/firewall-old.filter" 2>/dev/null; then
		Log error -s "Failed To Save Previous Firewall Rules"
		Release_Firewall_Lock
		return 1
	fi
	trap '' INT TERM
	reconcilestatus="1"
	while :; do
		if ! Purge_Skynet_IPTables_Rules; then
			Log error -s "Failed To Remove Previous Firewall Rules"
			break
		fi
		if ! Load_IPTables; then
			Log error -s "Failed To Load Firewall Blocking Rules"
			break
		fi
		if ! Load_IOT_Rules; then
			Log error -s "Failed To Load IoT Firewall Rules"
			break
		fi
		if Time_Is_Ready; then
			Load_LogIPTables || { Log error -s "Failed To Load Firewall Logging Rules"; break; }
		else
			Unload_LogIPTables
		fi
		Check_IPTables
		reconcilestatus="$?"
		[ "$reconcilestatus" = "0" ] || Log error -s "Firewall Rule Verification Failed ($fail)"
		break
	done
	if [ "$reconcilestatus" != "0" ]; then
		Restore_Skynet_IPTables_Rules || Log error -s "Failed To Restore Previous Firewall Rules"
	fi
	Set_Cleanup_Traps
	Release_Firewall_Lock
	return "$reconcilestatus"
}

Activate_Time_Dependent_State() {
	# Absolute temporary-rule deadlines and packet logging become safe only after
	# NTP has supplied a trustworthy wall clock.
	Time_Is_Ready || return 1
	Apply_Rule_Registry_Candidate "$skynetrules" || return 1
	Update_Domain_Rules "$skynetrules" cached || return 1
	Reconcile_Firewall_Rules || return 1
	rm -f "$TIME_PENDING"
}

Check_Running_State() {
	Check_IPSets || return 1
	Check_IPTables && return 0
	# Reconcile VPN-specific rules only after successful startup.
	[ -f "$STARTUP_READY" ] && [ ! -f "$STARTUP_PENDING" ] || return 1
	vpnruntimedrift="0"
	for vpnruntimefailure in $fail; do
		case "$vpnruntimefailure" in
			\#6|\#7|\#11|\#12|\#18|\#19) vpnruntimedrift="1" ;;
			\#25|\#26) ;;
			*) return 1 ;;
		esac
	done
	[ "$vpnruntimedrift" = "1" ] || return 1
	Log info -s "Native VPN State Changed - Updating Skynet Firewall Rules"
	Reconcile_Firewall_Rules
}

Require_Running() {
	if ! Check_Running_State; then
		Log error -s "Skynet Not Running - Exiting"
		echo
		exit 1
	fi
}

Unload_IPSets() {
	Destroy_IPSets \
		Skynet-Master Skynet-MasterWL Skynet-Blacklist Skynet-BlockedRanges \
		Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-BlacklistDomains \
		Skynet-UserBans Skynet-TemporaryBans Skynet-UserWhitelist Skynet-IOT
}

Unload_Cron() {
	# If no argument or "all", reset $@ to the full list
	if [ -z "$1" ] || [ "$1" = "all" ]; then
		set -- "save" "maintenance" "collect" "banmalware" "autoupdate" "checkupdate" "genstats" "rules" "countries"
	fi

	cronstatus="0"
	for job in "$@"; do
		case "$job" in
			save)
				cru d Skynet_save || cronstatus="1"
			;;
			maintenance)
				cru d Skynet_maintenance || cronstatus="1"
			;;
			collect)
				cru d Skynet_collect || cronstatus="1"
			;;
			banmalware)
				cru d Skynet_banmalware || cronstatus="1"
			;;
			autoupdate)
				cru d Skynet_autoupdate || cronstatus="1"
			;;
			checkupdate)
				cru d Skynet_checkupdate || cronstatus="1"
			;;
			genstats)
				cru d Skynet_genstats || cronstatus="1"
			;;
			rules)
				cru d Skynet_rules || cronstatus="1"
			;;
			countries)
				cru d Skynet_countries || cronstatus="1"
			;;
			*)
				echo "[*] Warning: Unknown Cron Job '$job'"
			;;
		esac
		done
	[ "$cronstatus" = "0" ]
}

Load_Cron() {
	cronstatus="0"
	for job in "$@"; do
		case "$job" in
			collect)
				if Is_Enabled "$logmode"; then
					cru a Skynet_collect '*/30 * * * * SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall collect' || cronstatus="1"
				else
					cru d Skynet_collect || cronstatus="1"
				fi
			;;
			maintenance)
				min=$(Generate_Random_Number 0 59)
				cru a Skynet_maintenance "$min * * * * SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall maintenance" || cronstatus="1"
			;;
			banmalwaredaily)
				hour="${banmalwarehour:-auto}"
				[ "$hour" != "auto" ] || hour=$(Generate_Random_Number 1 23)
				cru a Skynet_banmalware "25 $hour * * * SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall banmalware" || cronstatus="1"
			;;
			banmalwareweekly)
				hour="${banmalwarehour:-auto}"
				[ "$hour" != "auto" ] || hour=$(Generate_Random_Number 1 23)
				cru a Skynet_banmalware "25 $hour * * Mon SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall banmalware" || cronstatus="1"
			;;
			autoupdate)
				min=$(Generate_Random_Number 3 23)
				cru a Skynet_autoupdate "$min 1 * * Mon SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall update" || cronstatus="1"
			;;
			checkupdate)
				min=$(Generate_Random_Number 3 23)
				cru a Skynet_checkupdate "$min 1 * * Mon SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall update check" || cronstatus="1"
			;;
			genstats)
				Is_Enabled "$logmode" || continue
				min=$(Generate_Random_Number 28 57)
				cru a Skynet_genstats "$min 11,23 * * * SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall debug genstats" || cronstatus="1"
			;;
			rules)
				min=$(Generate_Random_Number 0 59)
				cru a Skynet_rules "$min 0,6,12,18 * * * SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall rules refresh" || cronstatus="1"
			;;
			countries)
				countrycron="$(cru l)" || { cronstatus="1"; continue; }
				if [ -n "$countrylist" ]; then
					# Keep the existing time when refreshing so it cannot run twice on Sunday.
					if ! printf '%s\n' "$countrycron" | grep -qE '^[0-9]+ [0-9]+ \* \* Sun SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall ban country refresh #Skynet_countries#$'; then
						min=$(Generate_Random_Number 0 59)
						hour=$(Generate_Random_Number 1 23)
						cru a Skynet_countries "$min $hour * * Sun SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall ban country refresh" || cronstatus="1"
					fi
				elif printf '%s\n' "$countrycron" | grep -qF '#Skynet_countries#'; then
					cru d Skynet_countries || cronstatus="1"
				fi
			;;
			*)
				echo "[*] Warning: Unknown Cron Job '$job'"
			;;
		esac
		done
	[ "$cronstatus" = "0" ]
}

Check_Cron() {
	checkcronjobs="$(cru l)" || return 1
	[ "$(printf '%s\n' "$checkcronjobs" | grep -c "Skynet")" -ge "2" ] || return 1
	if [ -n "$countrylist" ]; then
		printf '%s\n' "$checkcronjobs" | grep -qE '^[0-9]+ [0-9]+ \* \* Sun SKYNET_ACTION_ORIGIN=cron sh /jffs/scripts/firewall ban country refresh #Skynet_countries#$'
	else
		! printf '%s\n' "$checkcronjobs" | grep -qF '#Skynet_countries#'
	fi
}

Generate_Random_Number() {
	awk -v min="$1" -v max="$2" -v freq=1 'BEGIN{"tr -cd 0-9 </dev/urandom | head -c 6" | getline seed; srand(seed); for(i=0;i<freq;i++)print int(min+rand()*(max-min+1))}'
}

############################
#- Validation And Parsing -#
############################

# These predicates read one value from stdin. Each IPv4 octet is constrained
# to 0-255; the functions differ only in CIDR policy and whether the whole line
# must match. Is_IP permits a host or /32, Is_Range requires /0-/31,
# Is_IPRange permits either, and Contains_IPRange searches within other text.
Is_IP() {
	grep -qE '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(32))?)$'
}

Is_Range() {
	grep -qE '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(1?[0-9]|2?[0-9]|3?[0-1])){1})$'
}

Is_IPRange() {
	grep -qE '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(1?[0-9]|2?[0-9]|3?[0-2]))?)$'
}

Normalize_IPSet_Entry() {
	printf '%s\n' "$2" | Normalize_IPSet_Entries "$1"
}

Normalize_IPSet_Entries() {
	# IPSet canonicalises networks to their network address. Do the same before a
	# value becomes a registry key so equivalent CIDRs cannot create two owners.
	# The any mode validates complete sidecars, allowing blank separator lines.
	case "$1" in ip|range|any) ;; *) return 1 ;; esac
	awk -v expected="$1" '
		BEGIN {
			blocks[32] = 1
			for (i = 31; i >= 0; i--) blocks[i] = blocks[i + 1] * 2
		}
		expected == "any" && $0 == "" { next }
		{
			parts = split($0, address, "/")
			if (parts > 2) exit 1
			octets = split(address[1], octet, ".")
			if (octets != 4) exit 1
			for (i = 1; i <= 4; i++) {
				if (octet[i] !~ /^[0-9]+$/ || octet[i] < 0 || octet[i] > 255) exit 1
			}
			prefix = parts == 2 ? address[2] : 32
			if (prefix !~ /^[0-9]+$/ || prefix < 0 || prefix > 32) exit 1
			if (expected == "ip" && prefix != 32) exit 1
			if (expected == "range" && (parts != 2 || prefix == 32)) exit 1
			count++
			if (prefix == 32) {
				printf "%d.%d.%d.%d\n", octet[1]+0, octet[2]+0, octet[3]+0, octet[4]+0
				next
			}
			value = (((octet[1] * 256) + octet[2]) * 256 + octet[3]) * 256 + octet[4]
			block = blocks[prefix + 0]
			value = int(value / block) * block
			first = int(value / 16777216); value -= first * 16777216
			second = int(value / 65536); value -= second * 65536
			third = int(value / 256); fourth = value - third * 256
			printf "%d.%d.%d.%d/%d\n", first, second, third, fourth, prefix
		}
		END { if (!count) exit 1 }'
}

Contains_IPRange() {
	grep -qE '(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(1?[0-9]|2?[0-9]|3?[0-2]))?)'
}

Is_MAC() {
	grep -qE '^([[:xdigit:]]{1,2}:){5}[[:xdigit:]]{1,2}$'
}

Is_Port() {
	awk 'NR == 1 && $0 ~ /^[0-9]{1,5}$/ && $0 >= 1 && $0 <= 65535 { valid = 1 }
		END { exit valid && NR == 1 ? 0 : 1 }'
}

Is_ASN() {
	awk 'NR == 1 && toupper($0) ~ /^AS[0-9]{1,6}$/ { valid = 1 }
		END { exit valid && NR == 1 ? 0 : 1 }'
}

Normalize_Log_Size() {
	# Bound retained history to 200MB and strip leading zeroes before arithmetic.
	printf '%s\n' "$1" | awk '
		NR != 1 || $0 !~ /^[0-9]+$/ || length($0) > 10 || $0+0 < 10 || $0+0 > 200 {bad=1}
		END {if (bad || NR != 1) exit 1; printf "%d\n", $0+0}'
}

Validate_WebUI_URL() {
	# One HTTP(S) URL with a non-empty host. Reject control characters and shell syntax.
	[ "${#1}" -le 512 ] && printf '%s\n' "$1" | awk '
		NR != 1 || $0 !~ /^https?:\/\/[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?([\/?#][A-Za-z0-9._~:\/?&=#%@+,-]*)?$/ {bad=1}
		{host=$0; sub(/^https?:\/\//,"",host); sub(/[\/?#].*/,"",host); if (split(host,parts,":")==2 && (length(parts[2])>5 || parts[2]+0<1 || parts[2]+0>65535)) bad=1}
		END {exit bad || NR != 1}'
}

Normalize_ASN_Arguments() {
	[ "$#" -gt "0" ] || return 1
	for asninput in "$@"; do
		printf '%s\n' "$asninput" | Is_ASN || return 1
	done
	printf '%s\n' "$@" | awk '
		{
			value = toupper($0)
			if (!seen[value]++) {
				if (output != "") output = output " "
				output = output value
			}
		}
		END { if (output == "") exit 1; print output }'
}

Is_Numeric() {
	case "$1" in
		*[!0-9]*) return 1 ;;  # If any non-digit, fail
		"")       return 1 ;;  # If empty, fail
		*)        return 0 ;;  # Otherwise, success
	esac
}

Normalize_List() {
	# Canonical list format is unique, space-separated values in supplied order.
	# Delimited CLI input is accepted alongside space-separated values;
	# leading, trailing or repeated delimiters are rejected as empty values.
	[ "$#" -gt "0" ] || return 1
	for listvalue in "$@"; do
		case "$listvalue" in
			""|,*|\|*|*,|*\||*,,*|*\|\|*) return 1 ;;
		esac
	done
	(
		IFS=' '
		awk '
		{
			gsub(/[|,]/, " ")
			for (i = 1; i <= NF; i++) {
				if (!seen[$i]++) {
					if (count++) printf " "
					printf "%s", $i
				}
			}
		}
		END {
			if (!count) exit 1
			print ""
		}' <<EOF
$*
EOF
	)
}

Normalize_Arguments_From() {
	# $1 is the one-based position of the first list value in the original
	# command. Forward every remaining positional argument to Normalize_List.
	listskip="$1"
	shift
	while [ "$listskip" -gt "1" ]; do
		[ "$#" -gt "0" ] || return 1
		shift
		listskip=$((listskip - 1))
	done
	Normalize_List "$@"
}

Is_Country_Code() {
	# Country blocking accepts the ISO-style codes exposed by the WebUI picker.
	# Checking locally prevents a provider alias from becoming saved configuration.
	supportedcountrycodes=" ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw "
	case "$supportedcountrycodes" in
		*" $1 "*) return 0 ;;
		*) return 1 ;;
	esac
}

Validate_IPSet_Entry_Type() {
	case "$1" in
		ip) printf '%s\n' "$2" | Is_IP ;;
		range) printf '%s\n' "$2" | Is_Range ;;
		iprange) printf '%s\n' "$2" | Is_IPRange ;;
		*) return 1 ;;
	esac
}

Parse_IPSet_Entry_Arguments() {
	# Parse one or more positional IPSet entries before any live change occurs.
	# A literal "comment" separates a batch from its single quoted comment:
	#   firewall ban ip 1.1.1.1 8.8.8.8 comment "Manual block"
	parseentrytype="$1"
	parsecommentlimit="$2"
	shift 2
	parsedentries=""
	parsedcomment=""
	parsederror=""
	parsecommentmode="0"

	if [ "$#" -eq "0" ]; then
		parsederror="Entry Field Can't Be Empty"
		return 1
	fi

	for parseentryvalue in "$@"; do
		if [ "$parseentryvalue" = "comment" ] && [ "$parsecommentmode" = "0" ]; then
			[ -n "$parsedentries" ] || { parsederror="Entry Field Can't Be Empty"; return 1; }
			parsecommentmode="1"
			continue
		fi
		case "$parsecommentmode" in
			0)
				parsenormalized="$(Normalize_IPSet_Entry "$parseentrytype" "$parseentryvalue")"
				if [ -z "$parsenormalized" ] || [ "$parsenormalized" != "${parseentryvalue%/32}" ]; then
					parsederror="$parseentryvalue Is Not A Valid IP/Range. Use ( comment \"text\" ) After All Entries"
					return 1
				fi
				parsedentries="${parsedentries}${parsedentries:+ }$parsenormalized"
			;;
			1)
				[ -n "$parseentryvalue" ] || { parsederror="Comment Field Can't Be Empty"; return 1; }
				parsedcomment="$parseentryvalue"
				parsecommentmode="2"
			;;
			*)
				parsederror="Only One Quoted Comment Can Follow The Comment Separator"
				return 1
			;;
		esac
	done

	if [ "$parsecommentmode" = "1" ]; then
		parsederror="Comment Field Can't Be Empty"
		return 1
	fi
	if ! Validate_IPSet_Comment "$parsedcomment" "$parsecommentlimit"; then
		parsederror="Comment Contains Invalid Characters Or Is Too Long. ${parsecommentlimit} Chars Max"
		return 1
	fi
	parsedentries="$(Normalize_List "$parsedentries")" || { parsederror="Entry Field Can't Be Empty"; return 1; }
	return 0
}

Parse_Ban_Arguments() {
	# Values precede the optional timeout and comment clauses. Keeping one strict
	# order makes every batch fully valid before the registry or IPSet is changed.
	parseentrytype="$1"
	parsecommentlimit="$2"
	shift 2
	parsedentries=""
	parsedcomment=""
	parsedtimeout=""
	parsedtimeoutseconds="0"
	parsedexpires="0"
	parsederror=""
	parsemode="entries"
	[ "$#" -gt "0" ] || { parsederror="Entry Field Can't Be Empty"; return 1; }
	while [ "$#" -gt "0" ]; do
		parsevalue="$1"
		shift
		case "$parsemode:$parsevalue" in
			entries:timeout)
				[ -n "$parsedentries" ] || { parsederror="Entry Field Can't Be Empty"; return 1; }
				[ "$#" -gt "0" ] || { parsederror="Timeout Value Can't Be Empty"; return 1; }
				parsedtimeout="$1"
				shift
				case "$parsedtimeout" in
					15m) parsedtimeoutseconds="900" ;;
					1h) parsedtimeoutseconds="3600" ;;
					6h) parsedtimeoutseconds="21600" ;;
					24h) parsedtimeoutseconds="86400" ;;
					7d) parsedtimeoutseconds="604800" ;;
					*) parsederror="Timeout Must Be 15m, 1h, 6h, 24h Or 7d"; return 1 ;;
				esac
				parsemode="after-timeout"
			;;
			entries:comment|after-timeout:comment)
				[ -n "$parsedentries" ] || { parsederror="Entry Field Can't Be Empty"; return 1; }
				[ "$#" -eq "1" ] && [ -n "$1" ] || { parsederror="One Quoted Comment Must Follow The Comment Separator"; return 1; }
				parsedcomment="$1"
				shift
				parsemode="done"
			;;
			entries:*)
				case "$parseentrytype" in
					asn) parsenormalized="$(Normalize_ASN_Arguments "$parsevalue")" || { parsederror="$parsevalue Is Not A Valid ASN"; return 1; } ;;
					*)
						parsenormalized="$(Normalize_IPSet_Entry "$parseentrytype" "$parsevalue")"
						if [ -z "$parsenormalized" ] || [ "$parsenormalized" != "${parsevalue%/32}" ]; then
							parsederror="$parsevalue Is Not A Valid IP/Range"
							return 1
						fi
					;;
				esac
				case " $parsedentries " in *" $parsenormalized "*) ;; *) parsedentries="${parsedentries}${parsedentries:+ }$parsenormalized" ;; esac
			;;
			*) parsederror="Use Values, Optional Timeout, Then Optional Comment"; return 1 ;;
		esac
	done
	[ -n "$parsedentries" ] || { parsederror="Entry Field Can't Be Empty"; return 1; }
	Validate_IPSet_Comment "$parsedcomment" "$parsecommentlimit" \
		|| { parsederror="Comment Contains Invalid Characters Or Is Too Long. ${parsecommentlimit} Chars Max"; return 1; }
	if [ "$parsedtimeoutseconds" -gt "0" ]; then
		Time_Is_Ready || { parsederror="Temporary Rules Require Synchronized Router Time"; return 1; }
		parsedexpires="$(($(date +%s) + parsedtimeoutseconds))"
	fi
	return 0
}

Validate_IPSet_Comment() {
	# Restore files quote comments directly. Backslashes, quotes, control bytes or
	# embedded newlines could alter AWK -v parsing or create another restore line.
	case "$1" in
		*\\*|*\"*) return 1 ;;
	esac
	[ "$(printf '%s' "$1" | wc -c)" -le "$2" ] || return 1
	printf '%s\n' "$1" | awk 'NR > 1 || /[[:cntrl:]]/ { invalid = 1 } END { exit invalid }'
}

List_To_CSV() {
	printf '%s\n' "$1" | awk '{$1 = $1; gsub(/ /, ","); print}'
}

List_To_Lines() {
	# Canonical internal lists are space-separated; consumers that require one
	# value per record use this conversion after the list has been validated.
	printf '%s\n' "$1" | tr ' ' '\n'
}

IPSet_Entry_Count() {
	# Terse mode avoids serialising every member merely to read the header count.
	# Stopped diagnostics allow absent sets; publication requires a successful read.
	if ! ipsetcountdata="$(ipset list -t "$1" 2>/dev/null)"; then
		[ "$2" != "strict" ] || return 1
		printf '0\n'
		return 0
	fi
	printf '%s\n' "$ipsetcountdata" | awk -F ': ' -v mode="$2" '
		/^Number of entries:/ && $2 ~ /^[0-9]+$/ { print $2; found = 1; exit }
		END { if (!found) { if (mode == "strict") exit 1; print 0 } }'
}

Update_Block_Counts() {
	# User and temporary policy share hash:net sets, so classify their saved
	# members while retaining the established IP and range totals in the UI.
	blockcountautomatic="$(IPSet_Entry_Count Skynet-Blacklist "$1")" || return 1
	blockcountdomains="$(IPSet_Entry_Count Skynet-BlacklistDomains "$1")" || return 1
	blockcountips="$((blockcountautomatic + blockcountdomains))"
	blockcountranges="$(IPSet_Entry_Count Skynet-BlockedRanges "$1")" || return 1
	blockcountwork="$TMP_DIR/block-counts.$$"
	if ! { ipset save Skynet-UserBans && ipset save Skynet-TemporaryBans; } > "$blockcountwork" 2>/dev/null; then
		rm -f "$blockcountwork"
		[ "$1" != "strict" ] || return 1
		: > "$blockcountwork" || return 1
	fi
	blockcountuser="$(awk '
		$1 == "add" {
			if (index($3, "/") && $3 !~ /\/32$/) ranges++
			else ips++
		}
		END {print ips + 0, ranges + 0}
	' "$blockcountwork")" || { rm -f "$blockcountwork"; return 1; }
	rm -f "$blockcountwork"
	blockcountuser="${blockcountuser:-0 0}"
	blacklist1count="$((blockcountips + ${blockcountuser%% *}))"
	blacklist2count="$((blockcountranges + ${blockcountuser#* }))"
}

Update_IPSet_Batch() {
	# Callers validate every entry before reaching this worker. Snapshot the
	# complete target set, build one restore transaction, and roll back the set
	# if ipset rejects any member of the batch.
	batchaction="$1"
	batchset="$2"
	batchcomment="$3"
	shift 3
	batchlist="$(Normalize_List "$@")" || return 1
	batchfile="$TMP_DIR/ipset-batch.$$"
	batchsnapshot="$TMP_DIR/ipset-snapshot.$$"

	case "$batchaction:$batchset" in
		add:Skynet-Whitelist|add:Skynet-Blacklist|add:Skynet-BlockedRanges|add:Skynet-IOT|\
		del:Skynet-Whitelist|del:Skynet-Blacklist|del:Skynet-BlockedRanges|del:Skynet-IOT) ;;
		*) Log error -s "Invalid Batched IPSet Operation ($batchaction $batchset)"; return 1 ;;
	esac
	if [ "$batchset" = "Skynet-IOT" ]; then
		# Match the canonical addresses returned by ipset save, including /32 and
		# CIDRs supplied with host bits, before checking membership or duplicates.
		batchlist="$(List_To_Lines "$batchlist" | Normalize_IPSet_Entries any)" || return 1
		batchlist="$(Normalize_List "$batchlist")" || return 1
	fi
	if ! Validate_IPSet_Comment "$batchcomment" 255; then
		Log error -s "IPSet Comment Contains Invalid Characters Or Is Too Long"
		return 1
	fi

	if ! ipset save "$batchset" > "$batchsnapshot" 2>/dev/null; then
		rm -f "$batchfile" "$batchsnapshot"
		Log error -s "Failed To Snapshot IPSet ($batchset)"
		return 1
	fi
	# Keep membership only for requested values and emit changes in request order.
	if ! awk -v setname="$batchset" -v action="$batchaction" \
		-v entries="$batchlist" -v comment="$batchcomment" '
		BEGIN {
			count = split(entries, requested, " ")
			for (i = 1; i <= count; i++) wanted[requested[i]] = 1
		}
		$1 == "add" && $2 == setname && ($3 in wanted) { present[$3] = 1 }
		END {
			for (i = 1; i <= count; i++) {
				entry = requested[i]
				if (action == "add" && !(entry in present))
					printf "add %s %s comment \"%s\"\n", setname, entry, comment
				else if (action == "del" && entry in present)
					printf "del %s %s\n", setname, entry
			}
		}' "$batchsnapshot" > "$batchfile"; then
		rm -f "$batchfile" "$batchsnapshot"
		return 1
	fi

	if [ ! -s "$batchfile" ]; then
		rm -f "$batchfile" "$batchsnapshot"
		return 0
	fi
	if ipset restore < "$batchfile"; then
		batchenforced="0"
		if [ "$batchaction:$batchset" = "add:Skynet-IOT" ]; then
			batchiotentries="$(awk '$1 == "add" {print $3}' "$batchfile")" \
				&& Revalidate_IOT_Connections "$batchiotentries" || batchenforced="1"
		fi
		if [ "$batchenforced" = "0" ]; then
			rm -f "$batchfile" "$batchsnapshot"
			return 0
		fi
	fi

	if ipset flush "$batchset" 2>/dev/null && ipset restore -! < "$batchsnapshot" 2>/dev/null; then
		batchrollback="Previous Entries Restored"
	else
		batchrollback="Rollback Failed - Manual Recovery Required"
	fi
	rm -f "$batchfile" "$batchsnapshot"
	Log error -s "Failed To Update IPSet ($batchset) - $batchrollback"
	return 1
}

# Apply a prepared add/del file containing only Skynet data sets. Every affected
# set is restored together if any operation fails. An internal caller may supply
# a current snapshot it already needed, avoiding a second full IPSet export.
Apply_IPSet_File() {
	ipsetfile="$1"
	ipsetsnapshot="$2"
	ipsetsnapshotowned="0"
	ipseteffective="$TMP_DIR/ipset-file-effective.$$"
	ipsetrollback="$TMP_DIR/ipset-file-rollback.$$"
	ipsetnames="$(awk '
		$1 != "add" && $1 != "del" { exit 1 }
		$2 != "Skynet-Blacklist" && $2 != "Skynet-BlockedRanges" && $2 != "Skynet-Whitelist" { exit 1 }
		NF < 3 { exit 1 }
		!seen[$2]++ { output = output (output == "" ? "" : " ") $2 }
		END { if (NR == 0) exit 1; print output }
	' "$ipsetfile")" || return 1
	if [ -n "$ipsetsnapshot" ]; then
		[ -s "$ipsetsnapshot" ] || return 1
	else
		ipsetsnapshot="$TMP_DIR/ipset-file-snapshot.$$"
		ipsetsnapshotowned="1"
		true > "$ipsetsnapshot" || return 1
		for ipsetname in $ipsetnames; do
			if ! ipset save "$ipsetname" >> "$ipsetsnapshot" 2>/dev/null; then
				rm -f "$ipsetsnapshot"
				return 1
			fi
		done
	fi
	# Remove no-op additions and deletions against the snapshot first. The
	# remaining restore can then run in strict mode and expose any failed member.
	awk '
		NR == FNR {
			if ($1 == "add") present[$2 SUBSEP $3] = 1
			next
		}
		$1 == "add" {
			key = $2 SUBSEP $3
			if (!(key in present)) { print; present[key] = 1 }
			next
		}
		$1 == "del" {
			key = $2 SUBSEP $3
			if (key in present) { print; delete present[key] }
		}
	' "$ipsetsnapshot" "$ipsetfile" > "$ipseteffective" || {
		[ "$ipsetsnapshotowned" = "0" ] || rm -f "$ipsetsnapshot"
		rm -f "$ipseteffective"
		return 1
	}
	if [ ! -s "$ipseteffective" ] || ipset restore < "$ipseteffective"; then
		[ "$ipsetsnapshotowned" = "0" ] || rm -f "$ipsetsnapshot"
		rm -f "$ipseteffective"
		return 0
	fi
	for ipsetname in $ipsetnames; do
		ipset flush "$ipsetname" 2>/dev/null
	done
	if ! awk '$1 == "add"' "$ipsetsnapshot" > "$ipsetrollback" \
		|| ! ipset restore < "$ipsetrollback" 2>/dev/null; then
		Log error -s "Failed To Fully Restore IPSet Data"
	fi
	[ "$ipsetsnapshotowned" = "0" ] || rm -f "$ipsetsnapshot"
	rm -f "$ipseteffective" "$ipsetrollback"
	Log error -s "Failed To Apply IPSet File - Previous Entries Restored"
	return 1
}

Replace_Range_IPSet_Entries() {
	# Build a complete replacement beside the live range set, excluding entries
	# identified by one fixed comment marker and adding the prepared replacement.
	# The single IPSet swap is atomic, so interruption cannot expose a partial set.
	rangereplacemarker="$1"
	rangereplaceinput="$2"
	# The country transaction owns this snapshot until commit or rollback.
	rangereplacesnapshot="$3"
	rangereplacetmp="Skynet-Ranges-Tmp"
	cleanupipsets="${cleanupipsets}${cleanupipsets:+ }${rangereplacetmp}"
	rangereplacerestore="$TMP_DIR/range-replace-new.$$"

	if [ ! -s "$rangereplacesnapshot" ] \
		|| ! awk -v marker="$rangereplacemarker" -v target="$rangereplacetmp" '
			$1 == "add" && $2 == "Skynet-BlockedRanges" && !index($0, marker) {
				$2 = target
				print
			}' "$rangereplacesnapshot" > "$rangereplacerestore" \
		|| ! awk -v target="$rangereplacetmp" '
			$1 != "add" || $2 != "Skynet-BlockedRanges" || NF < 3 { invalid = 1; exit }
			{ $2 = target; print }
			END { if (invalid || NR == 0) exit 1 }
		' "$rangereplaceinput" >> "$rangereplacerestore"; then
		rm -f "$rangereplacerestore"
		return 1
	fi

	Destroy_IPSets "$rangereplacetmp"
	rangereplacecount="$(wc -l < "$rangereplacerestore")" || return 1
	if ! Create_Sized_IPSet "$rangereplacetmp" Skynet-BlockedRanges "$rangereplacecount" \
		|| ! ipset restore -! < "$rangereplacerestore"; then
		Destroy_IPSets "$rangereplacetmp"
		rm -f "$rangereplacerestore"
		return 1
	fi

	trap '' INT TERM
	if ! ipset swap "$rangereplacetmp" Skynet-BlockedRanges; then
		Destroy_IPSets "$rangereplacetmp"
		Set_Cleanup_Traps
		rm -f "$rangereplacerestore"
		return 1
	fi
	Destroy_IPSets "$rangereplacetmp"
	Set_Cleanup_Traps
	rm -f "$rangereplacerestore"
}

Strip_Domain() {
	# Normalize URLs with one process. Only a leading www label is discarded;
	# embedded "www." text remains part of the hostname.
	awk '{
		value = tolower($0)
		sub(/^[[:space:]]*/, "", value)
		if (value ~ /^#/) next
		sub(/^https?:\/\//, "", value)
		sub(/\/.*/, "", value)
		sub(/^www\./, "", value)
		if (value != "" && !seen[value]++) print value
	}' "$@"
}

Normalize_Domain_Input() {
	# Validate already stripped values in one AWK pass. Single mode rejects the
	# complete input when invalid; list mode skips invalid values and de-duplicates
	# their final DNS form before any network work begins. Canonical mode validates
	# registry rows without de-duplicating ownership across different targets.
	awk -v mode="$1" '
		{
			value = tolower($0)
			sub(/\.$/, "", value)
			if (mode == "canonical") sub(/^www\./, "", value)
			lines++
			valid = length(value) >= 1 && length(value) <= 253
			count = split(value, labels, ".")
			for (i = 1; i <= count; i++) {
				if (length(labels[i]) < 1 || length(labels[i]) > 63 ||
					labels[i] !~ /^[a-z0-9-]+$/ ||
					substr(labels[i], 1, 1) == "-" ||
					substr(labels[i], length(labels[i]), 1) == "-") valid = 0
			}
			if (!valid) {
				invalid = 1
				next
			}
			if (mode == "canonical") print value
			else if (mode == "single") output = value
			else if (!seen[value]++) print value
		}
		END {
			if (mode == "canonical" && invalid) exit 1
			if (mode == "single") {
				if (invalid || lines != 1) exit 1
				print output
			}
		}'
}

Normalize_Domain() {
	# Accept one hostname or URL and emit one safe lowercase DNS name.
	printf '%s\n' "$1" | Strip_Domain | Normalize_Domain_Input single
}

Normalize_Domain_List() {
	# Batch equivalent used before bounded lookup pools.
	Strip_Domain "$@" | Normalize_Domain_Input list
}

LAN_CIDR_Lookup() {
	case "$1" in
		192.168.*) printf '%s\n' "192.168.0.0/16" ;;
		172.*) printf '%s\n' "172.16.0.0/12" ;;
		10.*) printf '%s\n' "10.0.0.0/8" ;;
	esac
}

########################
#- Output And Commands -#
########################

Display_Header() {
	case "$1" in
		1)
			printf '\n\n%-20s | %-55s | %-45s | %-60s\n' "--------------" "--------------" "--------------" "----------------------"
			printf '%-20s | %-55s | %-45s | %-60s\n' "| IP Address |" "| AlienVault |" "| Ban Reason |" "| Associated Domains |"
			printf '%-20s | %-55s | %-45s | %-60s\n\n' "--------------" "--------------" "--------------" "----------------------"
		;;
		2)
			printf '\n\n%-10s | %-20s | %-55s | %-45s | %-60s\n' "--------" "--------------" "--------------" "--------------" "----------------------"
			printf '%-10s | %-20s | %-55s | %-45s | %-60s\n' "| Hits |" "| IP Address |" "| AlienVault |" "| Ban Reason |" "| Associated Domains |"
			printf '%-10s | %-20s | %-55s | %-45s | %-60s\n\n' "--------" "--------------" "--------------" "--------------" "----------------------"
		;;
		3)
			printf '\n\n%-10s | %-10s | %-60s\n' "--------" "--------" "--------------"
			printf '%-10s | %-10s | %-60s\n' "| Hits |" "| Port |" "| SpeedGuide |"
			printf '%-10s | %-10s | %-60s\n\n' "--------" "--------" "--------------"
		;;
		4)
			printf '\n\n%-10s | %-16s | %-60s\n' "--------" "------------" "---------------"
			printf '%-10s | %-16s | %-60s\n' "| Hits |" "| Local IP |" "| Device Name |"
			printf '%-10s | %-16s | %-60s\n\n' "--------" "------------" "---------------"
		;;
		5)
			printf '\n\n%-20s | %-40s\n' "--------------" "---------"
			printf '%-20s | %-40s\n' "| IP Address |" "| List |"
			printf '%-20s | %-40s\n\n' "--------------" "---------"
		;;
		6)
			printf '╔══════════════════════════════════════════╦══════════════════╦══════════════════════╦══════════════════════╗\n'
			printf '║ %-40s ║ %-16s ║ %-20s ║ %-20s ║\n' "Device Name" "Local IP" "MAC Address" "Status"
			printf '╠══════════════════════════════════════════╬══════════════════╬══════════════════════╬══════════════════════╣\n'
		;;
		7)
			printf '╔═══════════════════════════════════╦═══════════════════════════════════════════════════════════════════════╗\n'
			printf '║ %-33s ║ %-69s ║\n' "Test Description" "Result"
			printf '╠═══════════════════════════════════╬═══════════════════════════════════════════════════════════════════════╣\n'
		;;
		8)
			printf '╔═══════════════════════════════════╦═══════════════════════════════════════════════════════════════════════╗\n'
			printf '║ %-33s ║ %-69s ║\n' "Setting" "Status"
			printf '╠═══════════════════════════════════╬═══════════════════════════════════════════════════════════════════════╣\n'
		;;
		9)
			printf '\n\n=============================================================================================================\n\n\n'
		;;
		10)
			printf '\n=============================================================================================================\n\n\n'
		;;
		11)
			printf '%-10s | %-18s | %-10s | %-18s | %-10s | %-20s\n' "---------" "-------------" "---------" "------------------" "---------" "------------------"
			printf '%-10s | %-18s | %-10s | %-18s | %-10s | %-20s\n' "| Proto |" "| Source IP |" "| SPort |" "| Destination IP |" "| DPort |" "| Identification |"
			printf '%-10s | %-18s | %-10s | %-18s | %-10s | %-20s\n\n' "---------" "-------------" "---------" "------------------" "---------" "------------------"
		;;
		*)
			echo "[*] Error - No Header Specified To Load"
		;;
	esac
}

Display_Settings_Category() {
	settingsdividerleft="═══════════════════════════════════"
	settingsdividerright="${settingsdividerleft}${settingsdividerleft}═"
	if [ "$2" != "first" ]; then
		printf '╠%s╬%s╣\n' "$settingsdividerleft" "$settingsdividerright"
	fi
	# Keep ANSI bytes outside the padded field so terminal colour never shifts
	# the table borders. Redirected debug output remains plain text.
	if [ -t 1 ] || [ -t 2 ]; then
		printf '║ \033[1;36m%-33s\033[0m ║ %-69s ║\n' "$1" ""
	else
		printf '║ %-33s ║ %-69s ║\n' "$1" ""
	fi
	printf '╠%s╬%s╣\n' "$settingsdividerleft" "$settingsdividerright"
	unset "settingsdividerleft" "settingsdividerright"
}

Display_Message() {
	btime="$(date +%s)"; printf "%-35s | " "$1"
}

Display_Result() {
	result="$(Grn "[$(($(date +%s) - btime))s]")"
	printf '%-8s\n' "$result"
}

Command_Not_Recognized() {
	Ylow "Command Not Recognized, Please Try Again"
	Ylow "For Help:   https://github.com/Adamm00/IPSet_ASUS#help-and-community"
	Ylow "Common Issues: https://github.com/Adamm00/IPSet_ASUS/wiki#common-issues"
	echo
	exit 2
}

Filter_Version() {
	grep -m1 -oE 'v[0-9]{1,2}([.][0-9]{1,2})([.][0-9]{1,2})'
}

Filter_Date() {
	grep -m1 -oE '[0-9]{1,2}([/][0-9]{1,2})([/][0-9]{1,4})'
}

Filter_IP() {
	grep -E '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9]))$'
}

Filter_IPLine() {
	grep -E '(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9]))([[:space:]]|$)'
}

Filter_OutIP() {
	grep -vE '^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9]))$'
}

# Match addresses Skynet must never treat as public threats: unspecified,
# RFC1918, CGNAT, loopback, link-local, documentation, benchmark, multicast and
# reserved space.
Is_PrivateIP() {
	grep -qE '^(0\.|10\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.|127\.|169\.254\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|192\.0\.0\.|192\.0\.2\.|192\.168\.|198\.(1[8-9])\.|198\.51\.100\.|203\.0\.113\.|2(2[4-9]|[3-4][0-9]|5[0-5])\.)'
}

Filter_PrivateIP() {
	grep -vE '^(0\.|10\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.0\.0\.|192\.0\.2\.|192\.168\.|198\.(1[8-9])\.|198\.51\.100\.|203\.0\.113\.|2(2[4-9]|[3-4][0-9]|5[0-5])\.)'
}

#############################
#- Lists And Whitelisting -#
#############################

Domain_Lookup() {
	# BusyBox nslookup includes the DNS server address before the answer. Track the
	# matching Name section so only answers for the requested CNAME chain escape.
	# A watchdog provides the timeout missing from older Merlin nslookup builds.
	# Status 3 means the resolver completed without a usable IPv4 answer. Older
	# BusyBox builds report other empty and failed replies identically, so those
	# remain transient and may use a recent validated cache.
	lookupdomain="$1"
	lookuptimeout="$2"
	lookupid="${4:-single}"
	case "$lookupid" in *[!A-Za-z0-9_-]*) return 1 ;; esac
	lookupresultfile="$TMP_DIR/ns.$(printf '%s' "$lookupdomain" | tr -c 'A-Za-z0-9' '_').$lookupid"
	lookupanswerfile="${lookupresultfile}.answers"

	(
		if [ -n "$3" ]; then
			nslookup "$lookupdomain" "$3" > "$lookupresultfile" 2>&1
		else
			nslookup "$lookupdomain" > "$lookupresultfile" 2>&1
		fi
	) &
	lookuppid=$!
	(
		trap 'kill "$lookupsleeppid" 2>/dev/null; wait "$lookupsleeppid" 2>/dev/null; exit' INT TERM
		sleep "$lookuptimeout" &
		lookupsleeppid=$!
		wait "$lookupsleeppid" 2>/dev/null && kill "$lookuppid" 2>/dev/null
	) >/dev/null 2>&1 &
	lookupwatchdogpid=$!

	wait "$lookuppid" 2>/dev/null
	lookupstatus="$?"
	kill "$lookupwatchdogpid" 2>/dev/null
	wait "$lookupwatchdogpid" 2>/dev/null

	# Some BusyBox builds return a failure status after printing usable answers.
	# Parsed IPv4 output is authoritative; an empty answer set still fails below.
	if [ -s "$lookupresultfile" ]; then
		if ! awk -v q="$lookupdomain" '
			BEGIN {
				# normalise query: strip trailing dot if present
				q = tolower(q)
				gsub(/\.$/, "", q)
				in_query = 0
			}

			# A matching Name section owns its following Address records,
			# including CNAME target blocks.
			/^Name:[[:space:]]*/ {
				name = tolower($2)
				gsub(/\.$/, "", name)
				if (!in_query && name == q)
					in_query = 1
				next
			}

			# Address records outside the query section belong to the DNS server block.
			in_query && /Address/ {
				for (i = 1; i <= NF; i++) {
					if ($i ~ /^((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])$/ && !seen[$i]++)
						print $i
				}
			}
		' "$lookupresultfile" > "$lookupanswerfile"; then
			rm -f "$lookupresultfile" "$lookupanswerfile"
			return 1
		fi
	fi

	if [ -s "$lookupanswerfile" ]; then
		cat "$lookupanswerfile"
		lookupstatus="$?"
	elif [ "$lookupstatus" = "0" ]; then
		lookupstatus="3"
	else
		lookupstatus="1"
	fi
	rm -f "$lookupresultfile" "$lookupanswerfile"
	return "$lookupstatus"
}

Resolve_Normalized_Domain_IP_List() {
	# The caller has already passed the hostname through Normalize_Domain or its
	# batch equivalent. A second immediate attempt absorbs transient DNS timeouts.
	# Two completed empty replies retain status 3. Indistinguishable resolver
	# errors remain transient and never retire a cached address early.
	domainresolveinput="$1"
	case "$2" in all|public) ;; *) return 1 ;; esac
	domainresolveattempt="0"
	domainresolveips=""
	domainresolvenegative="0"
	domainresolvetransient="0"
	while [ "$domainresolveattempt" -lt "2" ]; do
		domainresolveattempt=$((domainresolveattempt + 1))
		if [ -n "$3" ]; then
			domainlookupips="$(Domain_Lookup "$domainresolveinput" 3 "$3" "$4")"
		else
			domainlookupips="$(Domain_Lookup "$domainresolveinput" 3 "" "$4")"
		fi
		domainlookupstatus="$?"
		if [ "$domainlookupstatus" = "0" ] && [ -n "$domainlookupips" ]; then
			domainresolveips="$domainlookupips"
			break
		fi
		[ "$domainlookupstatus" = "3" ] && domainresolvenegative="1" || domainresolvetransient="1"
	done
	if [ -z "$domainresolveips" ]; then
		[ "$domainresolvenegative" = "1" ] && [ "$domainresolvetransient" = "0" ] && return 3
		return 1
	fi
	if [ "$2" = "public" ]; then
		domainresolveips="$(printf '%s\n' "$domainresolveips" | Filter_PrivateIP)"
		[ -n "$domainresolveips" ] || return 3
	fi
	Normalize_List "$domainresolveips"
}

Resolve_Domain_IP_List() {
	# Public command paths validate one value here; bulk workers normalise their
	# complete input once and call Resolve_Normalized_Domain_IP_List directly.
	domainresolveinput="$(Normalize_Domain "$1")" || return 1
	Resolve_Normalized_Domain_IP_List "$domainresolveinput" "$2" "$3"
}

Normalize_Domain_Rule_IPs() {
	# Dynamic domain sets store hosts only. Ban rules exclude private and reserved
	# answers; whitelist rules may intentionally reference local destinations.
	if [ "$1" = "ban" ]; then
		Filter_IP | Filter_PrivateIP | sort -u
	else
		Filter_IP | sort -u
	fi
}

Extract_V8_Domain_IPs() {
	domainlegacytarget="$1"
	domainlegacyvalue="$2"
	if [ "$domainlegacytarget" = "ban" ]; then
		domainlegacyset="Skynet-Blacklist"
		domainlegacyprefix="ManualBanD: "
	else
		domainlegacyset="Skynet-Whitelist"
		domainlegacyprefix="ManualWlistD: "
	fi
	domainlegacyraw="$TMP_DIR/domain-legacy-ips.$$"
	awk -v setname="$domainlegacyset" -v expected="$domainlegacyprefix$domainlegacyvalue" '
		$1 == "add" && $2 == setname {
			position = index($0, "comment \"")
			if (!position) next
			comment = substr($0, position + 9)
			sub(/\"$/, "", comment)
			if (tolower(comment) == tolower(expected)) print $3
		}
	' "$3" > "$domainlegacyraw" || return 1
	Normalize_Domain_Rule_IPs "$domainlegacytarget" < "$domainlegacyraw"
	domainlegacystatus="$?"
	rm -f "$domainlegacyraw"
	return "$domainlegacystatus"
}

Migrate_V8_Domain_Caches() {
	# Recover v8 domain answers from the saved snapshot before loading any sets.
	# Publish validated caches first; retries keep them and the original snapshot.
	# Unknown lookup times stay zero rather than extending old answers.
	domainmigrationdir="${skynetloc}/lists/rules"
	domainmigrationwork="$TMP_DIR/domain-migration.$$"
	domainmanifeststage="${rulestatusmanifest}.tmp.$$"
	[ ! -L "$domainmigrationdir" ] && [ ! -L "$rulestatusmanifest" ] || return 1
	mkdir -p "$domainmigrationdir" || return 1
	if [ -f "$rulestatusmanifest" ]; then
		Validate_Rule_Status_Manifest "$rulestatusmanifest" "$domainmigrationdir" || return 1
		cp -f "$rulestatusmanifest" "$domainmanifeststage" || return 1
	else
		true > "$domainmanifeststage" || return 1
	fi
	awk -F '\t' '$1 == "R2" && $4 == "domain" {print $3 "\t" $5}' "$skynetrules" > "$domainmigrationwork" || return 1
	while IFS="$(printf '\t')" read -r domainmigrationtarget domainmigrationvalue; do
		if awk -F '\t' -v target="$domainmigrationtarget" -v value="$domainmigrationvalue" \
			'$2 == target && $3 == value {found=1} END {exit !found}' "$domainmanifeststage"; then continue; fi
		domainmigrationips="$TMP_DIR/domain-migration-ips.$$"
		Extract_V8_Domain_IPs "$domainmigrationtarget" "$domainmigrationvalue" "$skynetipset" > "$domainmigrationips" || return 1
		[ -s "$domainmigrationips" ] || continue
		domainmigrationhash="$(SHA256_Hash "$domainmigrationips")" || return 1
		domainmigrationkey="$(printf '%s:%s\n' "$domainmigrationtarget" "$domainmigrationvalue" | SHA256_Hash | awk '{print substr($1,1,16)}')"
		domainmigrationname="domain.${domainmigrationkey}.${domainmigrationhash}.list"
		domainmigrationcache="$domainmigrationdir/$domainmigrationname"
		[ ! -L "$domainmigrationcache" ] || return 1
		if [ -e "$domainmigrationcache" ]; then
			cmp -s "$domainmigrationips" "$domainmigrationcache" || return 1
		else
			domaincachetmp="${domainmigrationcache}.tmp.$$"
			cp -f "$domainmigrationips" "$domaincachetmp" && chmod 600 "$domaincachetmp" \
				&& mv -f "$domaincachetmp" "$domainmigrationcache" || return 1
			rulemigrationpublished="${rulemigrationpublished}${rulemigrationpublished:+ }$domainmigrationcache"
		fi
		printf 'D2\t%s\t%s\tcached\t%s\t0\t0\t0\t0\t%s\t%s\n' "$domainmigrationtarget" \
			"$domainmigrationvalue" "$(wc -l < "$domainmigrationips")" "$domainmigrationhash" "$domainmigrationname" >> "$domainmanifeststage" || return 1
	done < "$domainmigrationwork"
	Validate_Rule_Status_Manifest "$domainmanifeststage" "$domainmigrationdir" || return 1
	if cmp -s "$domainmanifeststage" "$rulestatusmanifest"; then
		rm -f "$domainmanifeststage" || return 1
	else
		chmod 600 "$domainmanifeststage" && mv -f "$domainmanifeststage" "$rulestatusmanifest" || return 1
	fi
	rulemigrationpublished=""
	rm -f "$domainmigrationwork" "$TMP_DIR/domain-migration-ips.$$"
}

Validate_Domain_Rule_Cache() {
	[ -s "$1" ] && [ ! -L "$1" ] || return 1
	# Match the canonical cache bytes, including its final newline, without
	# rewriting and sorting each small file during every manifest check.
	domaincachemeasure="$(wc -lc < "$1")" || return 1
	domaincachecount="$(awk -v target="$2" -v measured="$domaincachemeasure" '
		BEGIN {split(measured, actual)}
		$0 !~ /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/ {exit 1}
		target == "ban" && $0 ~ /^(0\.|10\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.0\.0\.|192\.0\.2\.|192\.168\.|198\.(1[8-9])\.|198\.51\.100\.|203\.0\.113\.|2(2[4-9]|[3-4][0-9]|5[0-5])\.)/ {exit 1}
		NR > 1 && ("x" $0 <= "x" previous) {exit 1}
		{previous = $0; bytes += length($0) + 1}
		END {if (!NR || NR != actual[1] + 0 || bytes != actual[2] + 0) exit 1; print NR}
	' "$1")"
}

Validate_Bound_Domain_Rule_Cache() {
	# Fallback data must still match the count and checksum recorded for the same
	# logical rule. A merely well-formed but replaced cache is never trusted.
	Validate_Domain_Rule_Cache "$1" "$2" || return 1
	[ "$domaincachecount" = "$3" ] || return 1
	[ "${#4}" = "64" ] || return 1
	case "$4" in *[!0-9a-f]*) return 1 ;; esac
	[ "$(SHA256_Hash "$1" 2>/dev/null)" = "$4" ]
}

Validate_Rule_Status_Manifest() {
	# D2 rows bind each logical domain to its observed state and validated cache.
	# A migrated cache may have no known success time; only a DNS observation
	# can establish one. Such a cache is never reported as current.
	domainvalidatefile="$1"
	domainvalidatecache="$2"
	[ -f "$domainvalidatefile" ] || return 1
	domainvalidatevalues="$TMP_DIR/manifest-domains.$$"
	domainvalidatenormalized="$TMP_DIR/manifest-normalized.$$"
	: > "$domainvalidatevalues" || return 1
	domainvalidatestatus="0"
	awk -F '\t' -v domains="$domainvalidatevalues" '
		$1 == "D2" {
			if (NF != 11 || ($2 != "ban" && $2 != "whitelist") || $3 == "" \
				|| $4 !~ /^(current|cached|empty|expired|failed)$/ \
				|| $5 !~ /^[0-9]+$/ || $6 !~ /^[0-9]+$/ || $7 !~ /^[0-9]+$/ \
				|| $8 !~ /^[0-9]+$/ || $9 !~ /^[0-9]+$/ || $9 > 2) exit 1
			if ($4 == "current" || $4 == "cached") {
				if ($5 < 1 || ($4 == "current" && $7 < 1) || $10 !~ /^[0-9a-f]+$/ || length($10) != 64 \
					|| $11 !~ /^domain\.[0-9a-f]+\.[0-9a-f]+\.list$/) exit 1
				parts = split($11, cache, ".")
				if (parts != 4 || length(cache[2]) != 16 || length(cache[3]) != 64) exit 1
			} else if ($5 != 0 || $10 != "-" || $11 != "-") exit 1
		}
		$1 != "D2" { exit 1 }
		{
			key = $2 SUBSEP tolower($3)
			if (seen[key]++) exit 1
			print $3 > domains
		}
		END { if (NR && close(domains)) exit 1 }
	' "$domainvalidatefile" || domainvalidatestatus="1"
	if [ "$domainvalidatestatus" = "0" ] && [ -s "$domainvalidatevalues" ]; then
		Normalize_Domain_Input canonical < "$domainvalidatevalues" > "$domainvalidatenormalized" \
			&& cmp -s "$domainvalidatevalues" "$domainvalidatenormalized" || domainvalidatestatus="1"
	fi
	rm -f "$domainvalidatevalues" "$domainvalidatenormalized"
	[ "$domainvalidatestatus" = "0" ] || return 1
	[ -n "$domainvalidatecache" ] || return 0
	domainvalidatetab="$(printf '\t')"
	while IFS="$domainvalidatetab" read -r _domainversion domainvalidatetarget domainvalidatedomain domainvalidatestate domainvalidatecount _domainchecked _domainsuccess _domainchanged _domainmisses domainvalidatehash domainvalidatecachefile; do
		case "$domainvalidatestate" in empty|expired|failed) continue ;; esac
		domainvalidatekey="$(printf '%s:%s\n' "$domainvalidatetarget" "$domainvalidatedomain" | SHA256_Hash | awk '{print substr($1, 1, 16)}')"
		[ "$domainvalidatecachefile" = "domain.$domainvalidatekey.$domainvalidatehash.list" ] || return 1
		Validate_Bound_Domain_Rule_Cache "$domainvalidatecache/$domainvalidatecachefile" "$domainvalidatetarget" "$domainvalidatecount" "$domainvalidatehash" || return 1
	done < "$domainvalidatefile"
}

Prepare_Domain_Rule_Update() {
	# Resolve each logical domain once and compile complete ban/whitelist unions.
	# One completed empty lookup is treated as provisional; a second consecutive
	# empty lookup retires the old addresses. Scheduled refreshes bound stale
	# fallback to 24 hours. Before NTP, startup retains validated local answers.
	domainregistryfile="$1"
	domainupdatemode="$2"
	rulecachedir="${skynetloc}/lists/rules"
	domainstagedir="$TMP_DIR/domain-cache.$$"
	domainworklist="$TMP_DIR/domain-work.$$"
	domainworkstate="$TMP_DIR/domain-work-state.$$"
	domainmanifeststage="${rulestatusmanifest}.tmp.$$"
	domainbanfile="$TMP_DIR/domain-ban.$$"
	domainwhitelistfile="$TMP_DIR/domain-whitelist.$$"
	if [ -e "$rulecachedir" ]; then
		[ -d "$rulecachedir" ] && [ ! -L "$rulecachedir" ] || return 1
	else
		mkdir -p "$rulecachedir" || return 1
	fi
	mkdir -m 700 "$domainstagedir" || return 1
	awk -F '\t' '$1 == "R2" && $4 == "domain" && $7 == "enabled" {printf "%d~%s~%s\n", ++count, $3, $5}' \
		"$domainregistryfile" > "$domainworklist" || return 1
	if Time_Is_Ready; then domainnow="$(date +%s)"; else domainnow="0"; fi
	domainupdatefailed=""
	case "$domainupdatemode" in required|refresh|cached|startup) ;; *) return 1 ;; esac
	domainmanifestinput="$rulestatusmanifest"
	if [ -f "$rulestatusmanifest" ]; then
		Validate_Rule_Status_Manifest "$rulestatusmanifest" "" || return 1
	else
		domainmanifestinput="$TMP_DIR/domain-manifest-empty.$$"
		true > "$domainmanifestinput" || return 1
	fi
	# Load prior health once. This avoids scanning the complete manifest for each
	# domain as the registry grows.
	awk -v status="$domainmanifestinput" '
		BEGIN {
			while ((getline line < status) > 0) {
				n = split(line, field, "\t")
				if (field[1] != "D2") continue
				key = field[2] SUBSEP tolower(field[3])
				found[key] = 1; state[key] = field[4]; count[key] = field[5]; check[key] = field[6]; success[key] = field[7]
				changed[key] = field[8]
				misses[key] = field[9]; hash[key] = field[10]; cache[key] = field[11]
			}
			close(status)
		}
		{
			n = split($0, work, "~"); key = work[2] SUBSEP tolower(work[3])
			printf "%s~%s~%s~%d~%s~%s~%s~%s~%s~%s~%s~%s\n", work[1], work[2], work[3], \
				found[key] + 0, state[key], count[key] + 0, check[key] + 0, success[key] + 0, changed[key] + 0, \
				misses[key] + 0, hash[key], cache[key]
		}
	' "$domainworklist" > "$domainworkstate" || return 1
	if [ "$domainupdatemode" = "required" ] || [ "$domainupdatemode" = "refresh" ]; then
		Start_Background_Jobs
		while IFS='~' read -r domainworkerid domainworktarget domainworkvalue _domainoldfound _domainoldstate _domainoldcount _domainoldcheck _domainoldsuccess _domainoldchanged _domainoldmisses _domainoldhash _domainoldcache; do
			[ -n "$domainworkvalue" ] || continue
			(
				domainworkerraw="$TMP_DIR/domain-result.${domainworkerid}.raw"
				domainworkerstate="failed"
				if [ "$domainworktarget" = "ban" ]; then domainworkscope="public"; else domainworkscope="all"; fi
				if Resolve_Normalized_Domain_IP_List "$domainworkvalue" "$domainworkscope" "" "$domainworkerid" > "$domainworkerraw"; then
					domainworkerstatus="0"
				else
					domainworkerstatus="$?"
				fi
				if [ "$domainworkerstatus" = "0" ] \
					&& tr ' ' '\n' < "$domainworkerraw" | Normalize_Domain_Rule_IPs "$domainworktarget" > "$TMP_DIR/domain-result.${domainworkerid}.ips" \
					&& [ -s "$TMP_DIR/domain-result.${domainworkerid}.ips" ]; then
					domainworkerstate="current"
				elif [ "$domainworkerstatus" = "3" ]; then
					domainworkerstate="empty"
				fi
				rm -f "$domainworkerraw"
				printf '%s\n' "$domainworkerstate" > "$TMP_DIR/domain-result.${domainworkerid}.state"
			) &
			Wait_Background_Job_Slot 4
		done < "$domainworkstate"
		Wait_Background_Jobs
	fi
	true > "$domainmanifeststage" && true > "$domainbanfile" && true > "$domainwhitelistfile" || return 1
	while IFS='~' read -r domainworkerid domainworktarget domainworkvalue domainoldfound domainoldstate domainoldcount domainoldcheck domainoldsuccess domainoldchanged domainoldmisses domainoldhash domainoldcache; do
		case "$domainupdatemode" in
			cached|startup) domainresultstate="retained" ;;
			*) domainresultstate="$(sed -n '1p' "$TMP_DIR/domain-result.${domainworkerid}.state" 2>/dev/null)" ;;
		esac
		domainresultips="$TMP_DIR/domain-result.${domainworkerid}.ips"
		case "$domainoldcheck:$domainoldsuccess:$domainoldchanged:$domainoldmisses" in *[!0-9:]*|*::*|:*) domainoldcheck="0"; domainoldsuccess="0"; domainoldchanged="0"; domainoldmisses="0" ;; esac
		domainresultcheck="$domainnow"
		[ "$domainresultstate" != "retained" ] || domainresultcheck="$domainoldcheck"
		[ "$domainresultcheck" -gt "0" ] || domainresultcheck="$domainoldcheck"
		domaincachecandidate=""
		domaincachefresh="0"
		if { [ "$domainoldstate" = "current" ] || [ "$domainoldstate" = "cached" ]; } \
			&& [ -n "$domainoldcache" ] && [ "$domainoldcache" != "-" ] \
			&& Validate_Bound_Domain_Rule_Cache "$rulecachedir/$domainoldcache" "$domainworktarget" "$domainoldcount" "$domainoldhash"; then
			domaincachecandidate="$rulecachedir/$domainoldcache"
		fi
		if [ -n "$domaincachecandidate" ]; then
			# A cache-only pass is not a DNS observation. In particular, time
			# activation immediately follows v8 cache recovery during cold start.
			# Keep unknown-age migrated answers until the first real refresh;
			# failed DNS refreshes still cannot claim a fresh lookup timestamp.
			if [ "$domainnow" = "0" ] || { [ "$domainoldsuccess" = "0" ] \
				&& { [ "$domainupdatemode" = "startup" ] || [ "$domainupdatemode" = "cached" ]; }; }; then
				domaincachefresh="1"
			elif [ "$domainoldsuccess" -gt "0" ] 2>/dev/null \
				&& [ "$domainoldsuccess" -le "$domainnow" ] 2>/dev/null \
				&& [ "$((domainnow - domainoldsuccess))" -lt "$domaincachegrace" ] 2>/dev/null; then
				domaincachefresh="1"
			fi
		fi
		domainresultmisses="$domainoldmisses"
		case "$domainresultstate" in
			retained)
				# Cache-only reconciliation is not a DNS observation. Preserve the
				# empty-answer streak and last check, including before NTP is ready.
				if [ "$domaincachefresh" = "1" ]; then
					[ "$domaincachecandidate" = "$domainresultips" ] || cp -f "$domaincachecandidate" "$domainresultips" || return 1
					domainresultstate="$domainoldstate"
				else
					true > "$domainresultips" || return 1
					case "$domainoldstate" in
						empty|expired|failed) domainresultstate="$domainoldstate" ;;
						*) [ "$domainoldsuccess" -gt "0" ] && domainresultstate="expired" || domainresultstate="failed" ;;
					esac
				fi
			;;
			current)
				domainresultmisses="0"
			;;
			empty)
				# The manifest stores a bounded streak, not an unbounded failure count.
				[ "$domainresultmisses" -ge "$domainemptythreshold" ] || domainresultmisses=$((domainresultmisses + 1))
				if [ "$domainupdatemode" = "required" ] && [ "$domainoldfound" = "0" ]; then
					domainupdatefailed="${domainupdatefailed}${domainupdatefailed:+ }$domainworkvalue"
					continue
				elif [ "$domainresultmisses" -lt "$domainemptythreshold" ] && [ "$domaincachefresh" = "1" ]; then
					[ "$domaincachecandidate" = "$domainresultips" ] || cp -f "$domaincachecandidate" "$domainresultips" || return 1
					domainresultstate="cached"
				else
					true > "$domainresultips" || return 1
					domainresultstate="empty"
				fi
			;;
			*)
				domainresultmisses="0"
				if [ "$domaincachefresh" = "1" ]; then
					[ "$domaincachecandidate" = "$domainresultips" ] || cp -f "$domaincachecandidate" "$domainresultips" || return 1
					domainresultstate="cached"
				elif [ "$domainupdatemode" = "required" ] && [ "$domainoldfound" = "0" ]; then
					domainupdatefailed="${domainupdatefailed}${domainupdatefailed:+ }$domainworkvalue"
					continue
				else
					true > "$domainresultips" || return 1
					[ "$domainoldsuccess" -gt "0" ] 2>/dev/null && domainresultstate="expired" || domainresultstate="failed"
				fi
			;;
		esac
		if [ "$domainresultstate" = "current" ] || [ "$domainresultstate" = "cached" ]; then
			Validate_Domain_Rule_Cache "$domainresultips" "$domainworktarget" || return 1
			domainresulthash="$(SHA256_Hash "$domainresultips" 2>/dev/null)"
			domainresultkey="$(printf '%s:%s\n' "$domainworktarget" "$domainworkvalue" | SHA256_Hash | awk '{print substr($1, 1, 16)}')"
			domaincachefile="domain.${domainresultkey}.${domainresulthash}.list"
			cp -f "$domainresultips" "$domainstagedir/$domaincachefile" || return 1
			domainresultcount="$(wc -l < "$domainresultips" | tr -d ' ')"
			if [ "$domainresultstate" = "current" ] && { [ "$domainupdatemode" = "required" ] || [ "$domainupdatemode" = "refresh" ]; }; then
				domainresultsuccess="$domainnow"
				if [ "$domainresulthash" = "$domainoldhash" ]; then domainresultchanged="$domainoldchanged"; else domainresultchanged="$domainnow"; fi
			else
				domainresultsuccess="$domainoldsuccess"
				domainresultchanged="$domainoldchanged"
			fi
		else
			domainresultcount="0"
			domainresultsuccess="$domainoldsuccess"
			domainresulthash="-"
			domaincachefile="-"
			if [ "$domainoldstate:$domainoldhash" = "$domainresultstate:-" ]; then domainresultchanged="$domainoldchanged"; else domainresultchanged="$domainnow"; fi
		fi
		printf 'D2\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"$domainworktarget" "$domainworkvalue" "$domainresultstate" "$domainresultcount" "$domainresultcheck" \
			"$domainresultsuccess" "$domainresultchanged" "$domainresultmisses" "$domainresulthash" "$domaincachefile" >> "$domainmanifeststage" || return 1
		if [ "$domainworktarget" = "ban" ]; then
			[ ! -s "$domainresultips" ] || cat "$domainresultips" >> "$domainbanfile" || return 1
		else
			[ ! -s "$domainresultips" ] || cat "$domainresultips" >> "$domainwhitelistfile" || return 1
		fi
	done < "$domainworkstate"
	[ -z "$domainupdatefailed" ] || return 1
	sort -u "$domainbanfile" > "${domainbanfile}.dedup" && mv -f "${domainbanfile}.dedup" "$domainbanfile" || return 1
	sort -u "$domainwhitelistfile" > "${domainwhitelistfile}.dedup" && mv -f "${domainwhitelistfile}.dedup" "$domainwhitelistfile" || return 1
	Validate_Rule_Status_Manifest "$domainmanifeststage" "$domainstagedir" || return 1
	return 0
}

Restore_Domain_Rule_Sets() {
	[ -s "$domainsetsnapshot" ] || return 1
	domainsetrestore="$TMP_DIR/domain-sets-restore.$$"
	domainsetrestorelist="${1:-Skynet-Blacklist Skynet-BlockedRanges Skynet-Whitelist Skynet-BlacklistDomains Skynet-WhitelistDomains}"
	awk -v sets="$domainsetrestorelist" '
		BEGIN {split(sets, wanted, " "); for (i in wanted) include[wanted[i]] = 1}
		$1 == "add" && ($2 in include)
	' "$domainsetsnapshot" > "$domainsetrestore" || return 1
	domainsetstatus="0"
	for domainset in $domainsetrestorelist; do
		grep -qF "create $domainset " "$domainsetsnapshot" || continue
		ipset flush "$domainset" 2>/dev/null || domainsetstatus="1"
	done
	[ ! -s "$domainsetrestore" ] || ipset restore -! < "$domainsetrestore" 2>/dev/null || domainsetstatus="1"
	return "$domainsetstatus"
}

Rollback_Domain_Rule_Update() {
	trap '' INT TERM
	domaintransactionactive="0"
	domainrollbackstatus="0"
	if [ "${domainbanswapped:-0}" = "1" ] || [ "${domainwhitelistswapped:-0}" = "1" ]; then
		domainswaprestored="1"
	else
		domainswaprestored="0"
	fi
	if [ "${domainbanswapped:-0}" = "1" ]; then
		ipset swap "$domainbantmp" Skynet-BlacklistDomains 2>/dev/null || domainswaprestored="0"
		domainbanswapped="0"
	fi
	if [ "${domainwhitelistswapped:-0}" = "1" ]; then
		ipset swap "$domainwhitelisttmp" Skynet-WhitelistDomains 2>/dev/null || domainswaprestored="0"
		domainwhitelistswapped="0"
	fi
	if [ "${domainswapactive:-0}" = "1" ]; then
		Destroy_IPSets "$domainbantmp" "$domainwhitelisttmp"
		domainswapactive="0"
	fi
	if [ "$domainswaprestored" != "1" ] && [ "${domainsetsmodified:-0}" = "1" ]; then
		Restore_Domain_Rule_Sets || { Log error -s "Failed To Restore Domain Rule Sets"; domainrollbackstatus="1"; }
	fi
	if [ -d "$domaincacheold" ]; then
		for domaincacheoldfile in "$domaincacheold"/domain.*.list; do
			[ -f "$domaincacheoldfile" ] || continue
			domaincachetarget="$rulecachedir/${domaincacheoldfile##*/}"
			domaincachetmp="${domaincachetarget}.tmp.$$"
			cp -f "$domaincacheoldfile" "$domaincachetmp" && chmod 600 "$domaincachetmp" \
				&& mv -f "$domaincachetmp" "$domaincachetarget" || domainrollbackstatus="1"
		done
	fi
	ruleregistryrestore="${skynetrules}.tmp.$$"
	if ! cp -f "$domainregistryold" "$ruleregistryrestore" || ! chmod 600 "$ruleregistryrestore" \
		|| ! mv -f "$ruleregistryrestore" "$skynetrules"; then
		Log error -s "Failed To Restore Rule Registry"
		domainrollbackstatus="1"
	fi
	if [ -f "$domainmanifestold" ]; then
		domainmanifestrestore="${rulestatusmanifest}.tmp.$$"
		if ! cp -f "$domainmanifestold" "$domainmanifestrestore" || ! chmod 600 "$domainmanifestrestore" \
			|| ! mv -f "$domainmanifestrestore" "$rulestatusmanifest"; then
			Log error -s "Failed To Restore Rule Health"
			domainrollbackstatus="1"
		fi
	else
		rm -f "$rulestatusmanifest" || domainrollbackstatus="1"
	fi
	Publish_Domain_Dnsmasq_Config || { Log error -s "Failed To Restore Domain DNS Rules"; domainrollbackstatus="1"; }
	# A manifest that could not be restored may still refer to candidate caches.
	# Remove them only after every recovery step has succeeded.
	if [ "$domainrollbackstatus" = "0" ]; then
		for domaincachetarget in $domainpublishedcaches; do rm -f "$domaincachetarget" || domainrollbackstatus="1"; done
	fi
	if [ "$domainrollbackstatus" != "0" ]; then
		domainrollbackpreserve="1"
		Log error -s "Domain Rule Recovery Failed - Recovery Files Retained ($TMP_DIR)"
	fi
	[ "${domainrollbackcleanup:-0}" = "1" ] || Set_Cleanup_Traps
	return "$domainrollbackstatus"
}

Build_Domain_Restore_Files() {
	# Cached answers retain their original deadline, not another full timeout on
	# each refresh. Shared addresses use the latest valid owner's deadline. The
	# default timeout remains available for new answers learned by dnsmasq.
	domainrestoresuffix="$1"
	if Time_Is_Ready; then domainrestorenow="$(date +%s)"; else domainrestorenow="0"; fi
	true > "$domainbanrestore" && true > "$domainwhitelistrestore" || return 1
	awk -F '\t' -v cache="$domainstagedir" -v now="$domainrestorenow" -v grace="$domaincachegrace" \
		-v suffix="$domainrestoresuffix" -v ban="$domainbanrestore" -v whitelist="$domainwhitelistrestore" '
		$1 == "D2" && ($4 == "current" || $4 == "cached") {
			timeout = grace
			if (now > 0 && $7 > 0) {
				timeout = $7 + grace - now
				if (timeout > grace) timeout = grace
				# A deadline reached during staging must not become timeout 0,
				# which IPSet interprets as permanent. Allow only one final second.
				if (timeout < 1) timeout = 1
			}
			file = cache "/" $11
			while ((status = getline ip < file) > 0) {
				key = $2 SUBSEP ip
				if (timeout > lifetime[key]) lifetime[key] = timeout
			}
			close(file)
			if (status < 0) {failed = 1; exit 1}
		}
		END {
			if (failed) exit 1
			for (key in lifetime) {
				split(key, owner, SUBSEP)
				setname = owner[1] == "ban" ? "Skynet-BlacklistDomains" : "Skynet-WhitelistDomains"
				output = owner[1] == "ban" ? ban : whitelist
				printf "add %s%s %s timeout %d comment \"DomainRule\"\n", setname, suffix, owner[2], lifetime[key] > output
			}
			close(ban); close(whitelist)
		}
	' "$domainmanifeststage"
}

Apply_Domain_Rule_Update() {
	# Swap both dynamic sets, publish cache/registry state, then persist. Temporary
	# sets retain the exact previous members until the complete transaction commits.
	domainregistrycandidate="$1"
	# Complete-registry recovery may retry in this process. Keep each attempt's
	# snapshots separate so a later failure cannot overwrite earlier good state.
	domainrecoverycount=$((${domainrecoverycount:-0} + 1))
	domainrecoverydir="$TMP_DIR/domain-recovery.$$.$domainrecoverycount"
	mkdir -m 700 "$domainrecoverydir" || return 1
	domainsetsnapshot="$domainrecoverydir/sets"
	domainmanifestold="$domainrecoverydir/manifest"
	domainregistryold="$domainrecoverydir/registry"
	domaincacheold="$domainrecoverydir/cache"
	domainpublishedcaches=""
	domainsetsmodified="0"
	{ ipset save Skynet-BlacklistDomains \
		&& ipset save Skynet-WhitelistDomains; } > "$domainsetsnapshot" 2>/dev/null || return 1
	grep -q '^create Skynet-BlacklistDomains ' "$domainsetsnapshot" \
		&& grep -q '^create Skynet-WhitelistDomains ' "$domainsetsnapshot" || return 1
	domainliveban="$TMP_DIR/domain-live-ban.$$"
	domainlivewhitelist="$TMP_DIR/domain-live-whitelist.$$"
	awk '$1 == "add" && $2 == "Skynet-BlacklistDomains" {print $3}' "$domainsetsnapshot" | sort -u > "$domainliveban" || return 1
	awk '$1 == "add" && $2 == "Skynet-WhitelistDomains" {print $3}' "$domainsetsnapshot" | sort -u > "$domainlivewhitelist" || return 1
	if cmp -s "$domainliveban" "$domainbanfile" && cmp -s "$domainlivewhitelist" "$domainwhitelistfile"; then
		domainmembershipchanged="0"
	else
		domainmembershipchanged="1"
	fi
	domainswapactive="0"
	domainbanswapped="0"
	domainwhitelistswapped="0"
	cp -f "$skynetrules" "$domainregistryold" || return 1
	[ ! -f "$rulestatusmanifest" ] || cp -f "$rulestatusmanifest" "$domainmanifestold" || return 1
	mkdir -m 700 "$domaincacheold" || return 1
	if [ -s "$domainmanifestold" ]; then
		awk -F '\t' '$1 == "D2" && $11 != "-" {print $11}' "$domainmanifestold" | while IFS= read -r domainoldcachefile; do
			[ -f "$rulecachedir/$domainoldcachefile" ] || continue
			cp -f "$rulecachedir/$domainoldcachefile" "$domaincacheold/$domainoldcachefile" || exit 1
		done || return 1
	fi
	domainbanrestore="$TMP_DIR/domain-ban-restore.$$"
	domainwhitelistrestore="$TMP_DIR/domain-whitelist-restore.$$"
	if [ "$domainmembershipchanged" = "0" ]; then
		# Identical unions only need their live timeouts renewed. Registry and cache
		# publication remain transactional, but no set rebuild or persistence write
		# is needed when membership did not change.
		Build_Domain_Restore_Files "" || return 1
		# A restore stream may fail after renewing some entries. Arm rollback
		# before the first live write, just as the replacement-set path does.
		domaintransactionactive="1"
		domainsetsmodified="1"
		[ ! -s "$domainbanrestore" ] || ipset restore -! < "$domainbanrestore" || { Rollback_Domain_Rule_Update; return 1; }
		[ ! -s "$domainwhitelistrestore" ] || ipset restore -! < "$domainwhitelistrestore" || { Rollback_Domain_Rule_Update; return 1; }
	else
		domainbantmp="Skynet-BlacklistDomains-Tmp"
		domainwhitelisttmp="Skynet-WhitelistDomains-Tmp"
		cleanupipsets="${cleanupipsets}${cleanupipsets:+ }$domainbantmp $domainwhitelisttmp"
		Destroy_IPSets "$domainbantmp" "$domainwhitelisttmp"
		domainbancount="$(wc -l < "$domainbanfile")" && domainwhitelistcount="$(wc -l < "$domainwhitelistfile")" || return 1
		Create_Sized_IPSet "$domainbantmp" Skynet-BlacklistDomains "$domainbancount" || return 1
		Create_Sized_IPSet "$domainwhitelisttmp" Skynet-WhitelistDomains "$domainwhitelistcount" || return 1
		Build_Domain_Restore_Files "-Tmp" || return 1
		[ ! -s "$domainbanrestore" ] || ipset restore -! < "$domainbanrestore" || return 1
		[ ! -s "$domainwhitelistrestore" ] || ipset restore -! < "$domainwhitelistrestore" || return 1
		trap '' INT TERM
		if ! ipset swap "$domainbantmp" Skynet-BlacklistDomains; then
			Set_Cleanup_Traps
			return 1
		fi
		domainbanswapped="1"
		domainswapactive="1"
		domaintransactionactive="1"
		domainsetsmodified="1"
		if ! ipset swap "$domainwhitelisttmp" Skynet-WhitelistDomains; then
			Rollback_Domain_Rule_Update || Log error -s "Failed To Restore Dynamic Domain Sets"
			return 1
		fi
		domainwhitelistswapped="1"
	fi
	domaintransactionactive="1"
	for domaincachecandidate in "$domainstagedir"/domain.*.list; do
		[ -f "$domaincachecandidate" ] || continue
		domaincachetarget="$rulecachedir/${domaincachecandidate##*/}"
		[ ! -L "$domaincachetarget" ] || { Rollback_Domain_Rule_Update; return 1; }
		# Content-bound files are immutable. Retain an identical installed cache
		# without rewriting USB storage on every successful lookup.
		cmp -s "$domaincachecandidate" "$domaincachetarget" && continue
		domaincachetmp="${domaincachetarget}.tmp.$$"
		[ -f "$domaincachetarget" ] || domainpublishedcaches="${domainpublishedcaches}${domainpublishedcaches:+ }$domaincachetarget"
		if ! cp -f "$domaincachecandidate" "$domaincachetmp" || ! chmod 600 "$domaincachetmp" \
			|| ! mv -f "$domaincachetmp" "$domaincachetarget"; then
			Rollback_Domain_Rule_Update
			return 1
		fi
	done
	if [ -L "$rulestatusmanifest" ] || ! chmod 600 "$domainmanifeststage" || ! mv -f "$domainmanifeststage" "$rulestatusmanifest"; then
		Rollback_Domain_Rule_Update
		return 1
	fi
	if [ "$domainregistrycandidate" != "$skynetrules" ]; then
		rulestagefile="$domainregistrycandidate"
		if ! Publish_Staged_Rule_Registry; then
			Rollback_Domain_Rule_Update
			return 1
		fi
	fi
	if ! Publish_Domain_Dnsmasq_Config; then
		Rollback_Domain_Rule_Update
		return 1
	fi
	[ "$domainswapactive" != "1" ] || Destroy_IPSets "$domainbantmp" "$domainwhitelisttmp"
	domainswapactive="0"
	domainbanswapped="0"
	domainwhitelistswapped="0"
	domaintransactionactive="0"
	Set_Cleanup_Traps
	nocfg="1"
	# Content-addressed caches not referenced by the committed manifest are stale.
	for domaincachetarget in "$rulecachedir"/domain.*.list; do
		[ -f "$domaincachetarget" ] || continue
		awk -F '\t' -v cache="${domaincachetarget##*/}" '$1 == "D2" && $11 == cache {found = 1} END {exit !found}' "$rulestatusmanifest" \
			|| rm -f "$domaincachetarget"
	done
	return 0
}

Update_Domain_Rules() {
	domainregistrycandidate="$1"
	domainupdatemode="$2"
	domainupdatestatus="0"
	if Prepare_Domain_Rule_Update "$domainregistrycandidate" "$domainupdatemode"; then
		Apply_Domain_Rule_Update "$domainregistrycandidate" || domainupdatestatus="1"
	else
		domainupdatestatus="1"
	fi
	# Complete-registry rollback may invoke this worker again in the same process.
	# Release staging now, but retain rollback data until the caller also commits.
	if [ "${domaintransactionactive:-0}" != "1" ] && [ "${domainrollbackpreserve:-0}" != "1" ]; then
		[ -z "$domainstagedir" ] || rm -rf "$domainstagedir" || domainupdatestatus="1"
	fi
	return "$domainupdatestatus"
}

Clear_Registered_Rules() {
	# Remove one logical policy without touching automatic blacklist or whitelist
	# sources. Compiled sets are regenerated from the remaining R2 owners.
	registeredtarget="$1"
	Stage_Rule_Registry_Clear "$registeredtarget" || return "$?"
	registeredclearcandidate="$rulestagefile"
	Apply_Complete_Rule_Registry_Candidate "$registeredclearcandidate" remove || return 1
	nocfg="1"
	return 0
}

Save_IPSets() {
	# The snapshot is offline base state only. Compiled rule, domain, temporary and
	# master sets are rebuilt from their authoritative stores during initialization.
	# Sorting members makes the comparison independent of IPSet insertion order.
	saveipsetraw="$TMP_DIR/skynet.ipset.raw.$$"
	saveipsetadds="$TMP_DIR/skynet.ipset.adds.$$"
	saveipsetwork="$TMP_DIR/skynet.ipset"
	saveipsettmp="${skynetipset}.tmp.$$"
	saveipsetstage="open temporary export"
	if {
		for saveipsetname in Skynet-Whitelist Skynet-Blacklist Skynet-BlockedRanges Skynet-IOT; do
			saveipsetstage="export $saveipsetname"
			ipset save "$saveipsetname" || { saveipsetstage="$saveipsetstage, exit $?"; break; }
			saveipsetstage=""
		done
		[ -z "$saveipsetstage" ]
	} 2>/dev/null > "$saveipsetraw" \
		&& saveipsetstage="empty temporary export" && [ -s "$saveipsetraw" ] \
		&& saveipsetstage="validate and stage temporary export" && awk -v entries="$saveipsetadds" '
			BEGIN { printf "%s", "" > entries }
			$1 == "create" { creates++; print; next }
			$1 == "add" { print > entries; next }
			{ invalid = 1; exit 1 }
			END { if (close(entries) || invalid || creates != 4) exit 1 }
		' "$saveipsetraw" > "$saveipsetwork" \
		&& saveipsetstage="remove temporary export" && rm -f "$saveipsetraw" \
		&& saveipsetstage="sort temporary snapshot" && LC_ALL=C sort "$saveipsetadds" >> "$saveipsetwork" \
		&& saveipsetstage="empty sorted snapshot" && [ -s "$saveipsetwork" ]; then
		rm -f "$saveipsetraw" "$saveipsetadds"
		if cmp -s "$saveipsetwork" "$skynetipset" 2>/dev/null \
			|| { saveipsetstage="copy snapshot to install storage" && cp -f "$saveipsetwork" "$saveipsettmp" \
				&& saveipsetstage="set snapshot permissions" && chmod 600 "$saveipsettmp" \
				&& saveipsetstage="publish snapshot on install storage" && mv -f "$saveipsettmp" "$skynetipset"; }; then
			rm -f "$saveipsetwork"
			rm -f "$DURABLE_PENDING"
			return 0
		fi
	fi
	rm -f "$saveipsetraw" "$saveipsetadds" "$saveipsetwork" "$saveipsettmp"
	Log error "Failed To Save IPSet Data - Existing File Retained (${1:+$1: }$saveipsetstage)"
	return 1
}

Require_Save_IPSets() {
	Save_IPSets "$@" && return 0
	echo "[*] Failed To Save Changes"
	echo
	exit 1
}

Apply_Blacklist_File() {
	# Build the new IP and range sets off-line, then swap both into service. Signals
	# are deferred across the two swaps so they behave as one logical replacement.
	blacklisttempset="Skynet-Blacklist-Tmp"
	rangestempset="Skynet-BlockedRanges-Tmp"
	cleanupipsets="${cleanupipsets}${cleanupipsets:+ }${blacklisttempset} ${rangestempset}"
	blacklistrestore="$TMP_DIR/blacklist.restore"
	rangesrestore="$TMP_DIR/ranges.restore"
	Destroy_IPSets "$blacklisttempset" "$rangestempset"
	# Retained bans precede refreshed feed rows. Keep their ownership comments,
	# except that feed ownership must survive the subsequent AiProtection refresh.
	# Only AiProtection rows need buffering; strict restore still rejects bad data.
	if [ ! -s "$1" ] \
		|| ! awk -v target="$blacklisttempset" '$1 == "add" && $2 == "Skynet-Blacklist" {
			key=$3; sub(/\/32$/, "", key)
			if (key in aiprotect) {
				if (index($0, "comment \"BanMalware: ")) {
					sub(/^[[:space:]]*add[[:space:]]+[^[:space:]]+[[:space:]]+/, "add " target " "); print
					delete aiprotect[key]
				}
				next
			}
			if (seen[key]++) next
			sub(/^[[:space:]]*add[[:space:]]+[^[:space:]]+[[:space:]]+/, "add " target " ")
			if (index($0, "comment \"BanAiProtect")) aiprotect[key]=$0
			else print
		} END {for (key in aiprotect) print aiprotect[key]}' "$1" > "$blacklistrestore" \
		|| ! awk -v target="$rangestempset" '$1 == "add" && $2 == "Skynet-BlockedRanges" {
			key=$3; sub(/\/32$/, "", key)
			if (!seen[key]++) {sub(/^[[:space:]]*add[[:space:]]+[^[:space:]]+[[:space:]]+/, "add " target " "); print}
		}' "$1" > "$rangesrestore" \
		|| ! blacklistcount="$(wc -l < "$blacklistrestore")" \
		|| ! rangescount="$(wc -l < "$rangesrestore")" \
		|| ! Create_Sized_IPSet "$blacklisttempset" Skynet-Blacklist "$blacklistcount" \
		|| ! Create_Sized_IPSet "$rangestempset" Skynet-BlockedRanges "$rangescount" \
		|| ! ipset restore < "$blacklistrestore" \
		|| ! ipset restore < "$rangesrestore"; then
		Destroy_IPSets "$blacklisttempset" "$rangestempset"
		rm -f "$blacklistrestore" "$rangesrestore"
		return 1
	fi
	rm -f "$blacklistrestore" "$rangesrestore"

	trap '' INT TERM
	if ! ipset swap "$blacklisttempset" Skynet-Blacklist; then
		Destroy_IPSets "$blacklisttempset" "$rangestempset"
		Set_Cleanup_Traps
		return 1
	fi
	if ! ipset swap "$rangestempset" Skynet-BlockedRanges; then
		if ipset swap "$blacklisttempset" Skynet-Blacklist 2>/dev/null; then
			Destroy_IPSets "$blacklisttempset" "$rangestempset"
		else
			# The temporary blacklist still contains the recoverable previous set.
			cleanupipsets="$(printf '%s\n' "$cleanupipsets" | awk -v keep="$blacklisttempset" '{for (i=1;i<=NF;i++) if ($i != keep) output=output (output==""?"":" ") $i} END {print output}')"
			Destroy_IPSets "$rangestempset"
			Log error -s "Blacklist Rollback Failed - Previous Set Retained As $blacklisttempset"
		fi
		Set_Cleanup_Traps
		return 1
	fi
	Destroy_IPSets "$blacklisttempset" "$rangestempset"
	Set_Cleanup_Traps
}

Whitelist_Blocked_Private_IPs() {
	Time_Is_Ready || return 0
	if Is_Enabled "$unbanprivateip" && Is_Enabled "$logmode"; then
		# A custom logger may not have created its source yet after boot. Explicit
		# collection batches must still exist; losing one is a processing failure.
		if [ "$#" = "0" ] && [ ! -e "$syslogloc" ] && [ ! -L "$syslogloc" ]; then return 0; fi
		privateipfile="$TMP_DIR/private-whitelist.$$"
		# Extract inbound sources and outbound destinations in one syslog pass. The
		# prefix test mirrors Filter_PrivateIP's reserved IPv4 definition.
		awk '
			function private_ip(ip) {
				return ip ~ /^(0\.|10\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.0\.0\.|192\.0\.2\.|192\.168\.|198\.(1[8-9])\.|198\.51\.100\.|203\.0\.113\.|2(2[4-9]|[3-4][0-9]|5[0-5])\.)/
			}
			/kernel: (\[[^]]*\] )?\[BLOCKED - INBOUND\]/ { field = "SRC=" }
			/kernel: (\[[^]]*\] )?\[BLOCKED - OUTBOUND\]/ { field = "DST=" }
			!field { next }
			{
				for (i = 1; i <= NF; i++) {
					if (index($i, field) != 1) continue
					ip = substr($i, length(field) + 1)
					sub(/,.*/, "", ip)
					if (private_ip(ip) && !seen[ip]++) {
						printf "add Skynet-Whitelist %s comment \"Private IP\"\n", ip
						printf "del Skynet-Blacklist %s\n", ip
					}
					break
				}
				field = ""
			}
		' "${1:-$syslogloc}" > "$privateipfile" || { rm -f "$privateipfile"; return 1; }
		if [ -s "$privateipfile" ]; then
			Apply_IPSet_File "$privateipfile" || { rm -f "$privateipfile"; return 1; }
			Mark_Durable_State_Pending || { rm -f "$privateipfile"; return 1; }
		fi
		rm -f "$privateipfile"
	fi
}

Cleanup_AiProtect_Temp() {
	rm -f "$aiprotectfile" "$aiprotectold" "$aiprotectrecords" "$aiprotectschema" \
		"$aiprotectdomainsraw" "$aiprotectdomains" "$aiprotectmanifest" \
		"$aiprotectcachetmp" "$aiprotectoldmap" "$TMP_DIR"/aiprotect-result.*
}

Resolve_AiProtect_Domains() {
	# Cache contract: domain~latest event~last successful check~positive|negative
	# ~IPv4 list~last failed check. A newer event bypasses both TTLs. Failed
	# refreshes retain a previous positive mapping and are retried weekly instead
	# of on every malware update. Only the current six-field cache is read.
	aiprotectcache="${skynetloc}/lists/.aiprotect"
	aiprotectcachetmp="${aiprotectcache}.tmp.$$"
	aiprotectmanifest="$TMP_DIR/aiprotect-manifest.$$"
	aiprotectoldmap="$TMP_DIR/aiprotect-old-map.$$"
	aiprotectnow="$(date +%s)"
	aiprotectid="0"
	mkdir -p "${skynetloc}/lists" || return 1
	true > "$aiprotectmanifest" || return 1
	awk '
		index($0, "BanAiProtect: ") {
			domain = $0
			sub(/^.*BanAiProtect: /, "", domain)
			sub(/".*$/, "", domain)
			if (domain != "") {
				if (ips[domain] == "") ips[domain] = $3
				else ips[domain] = ips[domain] " " $3
			}
		}
		END { for (domain in ips) print domain "~" ips[domain] }
	' "$aiprotectold" > "$aiprotectoldmap" || return 1

	Start_Background_Jobs
	while IFS= read -r aiprotectdomain; do
		[ -n "$aiprotectdomain" ] || continue
		aiprotectid="$((aiprotectid + 1))"
		aiprotectevent="$(awk -F '|' -v domain="$aiprotectdomain" '
			$1 == "D" {
				value = tolower($2)
				sub(/^www\./, "", value)
				if (value == domain && $3 > newest) newest = $3
			}
			END { print newest + 0 }
		' "$aiprotectrecords")"
		aiprotectoldline="$(awk -F '~' -v domain="$aiprotectdomain" 'NF == 6 && $1 == domain {print; exit}' "$aiprotectcache" 2>/dev/null)"
		aiprotectrefresh="1"
		if [ -n "$aiprotectoldline" ]; then
			IFS='~' read -r _aiprotectdomain aiprotectoldevent aiprotectoldchecked aiprotectoldstate aiprotectoldips aiprotectoldfailure <<EOF
$aiprotectoldline
EOF
			case "$aiprotectoldevent" in ""|*[!0-9]*) aiprotectoldevent="0" ;; esac
			case "$aiprotectoldchecked" in ""|*[!0-9]*) aiprotectoldchecked="0" ;; esac
			case "$aiprotectoldfailure" in ""|*[!0-9]*) aiprotectoldfailure="0" ;; esac
			if [ "$aiprotectevent" -le "$aiprotectoldevent" ]; then
				case "$aiprotectoldstate" in
					positive)
						if [ "$aiprotectoldfailure" -gt "$aiprotectoldchecked" ] \
							&& [ "$((aiprotectnow - aiprotectoldfailure))" -lt 604800 ]; then
							aiprotectrefresh="0"
						elif [ "$((aiprotectnow - aiprotectoldchecked))" -lt 86400 ]; then
							aiprotectrefresh="0"
						fi
					;;
					negative) [ "$((aiprotectnow - aiprotectoldchecked))" -lt 604800 ] && aiprotectrefresh="0" ;;
				esac
			fi
		fi
		printf '%s~%s~%s~%s\n' "$aiprotectid" "$aiprotectdomain" "$aiprotectevent" "$aiprotectrefresh" >> "$aiprotectmanifest"
		if [ "$aiprotectrefresh" = "1" ]; then
			(
				aiprotectresolved="$(Resolve_Normalized_Domain_IP_List "$aiprotectdomain" public)" || aiprotectresolved=""
				if [ -n "$aiprotectresolved" ]; then
					printf 'positive~%s\n' "$aiprotectresolved"
				else
					printf 'negative~\n'
				fi > "$TMP_DIR/aiprotect-result.${aiprotectid}"
			) &
			Wait_Background_Job_Slot 4
		fi
	done < "$aiprotectdomains"
	Wait_Background_Jobs

	true > "$aiprotectcachetmp" || return 1
	while IFS='~' read -r aiprotectid aiprotectdomain aiprotectevent aiprotectrefresh; do
		aiprotectoldline="$(awk -F '~' -v domain="$aiprotectdomain" '$1 == domain {print; exit}' "$aiprotectcache" 2>/dev/null)"
		aiprotectoldevent="0"
		aiprotectoldchecked="0"
		aiprotectoldstate=""
		aiprotectoldips=""
		aiprotectoldfailure="0"
		if [ -n "$aiprotectoldline" ]; then
			IFS='~' read -r _aiprotectdomain aiprotectoldevent aiprotectoldchecked aiprotectoldstate aiprotectoldips aiprotectoldfailure <<EOF
$aiprotectoldline
EOF
		elif aiprotectoldips="$(awk -F '~' -v domain="$aiprotectdomain" '$1 == domain {print $2; exit}' "$aiprotectoldmap")" \
			&& [ -n "$aiprotectoldips" ]; then
			aiprotectoldstate="positive"
		fi

		aiprotectstate="$aiprotectoldstate"
		aiprotectips="$aiprotectoldips"
		aiprotectchecked="$aiprotectoldchecked"
		aiprotectfailure="$aiprotectoldfailure"
		if [ "$aiprotectrefresh" = "1" ]; then
			aiprotectresultstate="negative"
			aiprotectresultips=""
			if [ -s "$TMP_DIR/aiprotect-result.${aiprotectid}" ]; then
				IFS='~' read -r aiprotectresultstate aiprotectresultips < "$TMP_DIR/aiprotect-result.${aiprotectid}"
			fi
			if [ "$aiprotectresultstate" = "positive" ] && [ -n "$aiprotectresultips" ]; then
				aiprotectstate="positive"
				aiprotectips="$aiprotectresultips"
				aiprotectchecked="$aiprotectnow"
				aiprotectfailure="0"
			elif [ "$aiprotectoldstate" != "positive" ] || [ -z "$aiprotectoldips" ]; then
				aiprotectstate="negative"
				aiprotectips=""
				aiprotectchecked="$aiprotectnow"
				aiprotectfailure="0"
			else
				aiprotectfailure="$aiprotectnow"
			fi
		fi
		case "$aiprotectchecked" in ""|*[!0-9]*) aiprotectchecked="0" ;; esac
		case "$aiprotectfailure" in ""|*[!0-9]*) aiprotectfailure="0" ;; esac
		printf '%s~%s~%s~%s~%s~%s\n' "$aiprotectdomain" "$aiprotectevent" "$aiprotectchecked" "$aiprotectstate" "$aiprotectips" "$aiprotectfailure" >> "$aiprotectcachetmp" || return 1
		if [ "$aiprotectstate" = "positive" ]; then
			for ip in $aiprotectips; do
				printf 'add Skynet-Blacklist %s comment "BanAiProtect: %s"\n' "$ip" "$aiprotectdomain" >> "$aiprotectfile" || return 1
			done
		fi
	done < "$aiprotectmanifest"
}

Refresh_AiProtect() {
	if Is_Enabled "$banaiprotect" && [ -s /jffs/.sys/AiProtectionMonitor/AiProtectionMonitor.db ]; then
		# SQLite grouping reduces thousands of repeated rows to the values Skynet
		# consumes while retaining each domain's newest event for cache invalidation.
		# The live snapshot also supplies Apply_IPSet_File's rollback, avoiding a
		# second export of the complete blacklist.
		aiprotectfile="$TMP_DIR/aiprotect-update.$$"
		aiprotectold="$TMP_DIR/aiprotect-old.$$"
		aiprotectrecords="$TMP_DIR/aiprotect-records.$$"
		aiprotectschema="$TMP_DIR/aiprotect-schema.$$"
		aiprotectdomainsraw="$TMP_DIR/aiprotect-domains.raw"
		aiprotectdomains="$TMP_DIR/aiprotect-domains.list"
		if ! ipset save Skynet-Blacklist > "$aiprotectold" 2>/dev/null; then
			Cleanup_AiProtect_Temp
			return 1
		fi
		if ! awk '
			$1 == "add" && $2 == "Skynet-Blacklist" && index($0, "BanAiProtect") {
				printf "del Skynet-Blacklist %s\n", $3
			}' "$aiprotectold" > "$aiprotectfile"; then
			Cleanup_AiProtect_Temp
			return 1
		fi
		if ! sqlite3 -separator '|' /jffs/.sys/AiProtectionMonitor/AiProtectionMonitor.db 'PRAGMA table_info(monitor);' > "$aiprotectschema" \
			|| ! awk -F '|' '$2 == "timestamp" {timestamp=1} $2 == "src" {src=1} $2 == "dst" {dst=1} END {exit !(timestamp && src && dst)}' "$aiprotectschema" \
			|| ! sqlite3 -separator '|' /jffs/.sys/AiProtectionMonitor/AiProtectionMonitor.db '
			SELECT "S", src, MAX(timestamp) FROM monitor GROUP BY src
			UNION ALL
			SELECT "D", lower(dst), MAX(timestamp) FROM monitor GROUP BY lower(dst);
		' > "$aiprotectrecords"; then
			Cleanup_AiProtect_Temp
			return 1
		fi
		awk -F '|' '$1 == "S" { print $2 }' "$aiprotectrecords" | Filter_IP | Filter_PrivateIP \
			| awk '{printf "add Skynet-Blacklist %s comment \"BanAiProtect\"\n", $1 }' >> "$aiprotectfile"
		if ! awk '
			function is_ipv4(value, part, count, i) {
				count = split(value, part, ".")
				if (count != 4) return 0
				for (i = 1; i <= 4; i++) {
					if (part[i] !~ /^[0-9]+$/ || part[i] < 0 || part[i] > 255) return 0
				}
				return 1
			}
			BEGIN { FS = "|" }
			$1 == "D" {
				value = $2
				if (index(value, ":") == 0 && !is_ipv4(value)) print value
			}
		' "$aiprotectrecords" > "$aiprotectdomainsraw" \
			|| ! Normalize_Domain_List "$aiprotectdomainsraw" > "$aiprotectdomains"; then
			Cleanup_AiProtect_Temp
			return 1
		fi
		Resolve_AiProtect_Domains || { Cleanup_AiProtect_Temp; return 1; }
		if [ -s "$aiprotectfile" ] && ! Apply_IPSet_File "$aiprotectfile" "$aiprotectold"; then
			Cleanup_AiProtect_Temp
			return 1
		fi
		if [ -n "$aiprotectcachetmp" ] && ! mv -f "$aiprotectcachetmp" "$aiprotectcache"; then
			Log error -s "Failed To Save AiProtection Lookup Cache"
		fi
		Cleanup_AiProtect_Temp
	fi
}


Restore_IPSet_Snapshot() {
	ipsetrestorefile="$TMP_DIR/ipset-restore.$$"
	awk '$1 == "add"' "$2" > "$ipsetrestorefile" \
		|| { rm -f "$ipsetrestorefile"; return 1; }
	if ipset flush "$1" 2>/dev/null \
		&& { [ ! -s "$ipsetrestorefile" ] || ipset restore < "$ipsetrestorefile" 2>/dev/null; }; then
		rm -f "$ipsetrestorefile"
		return 0
	fi
	rm -f "$ipsetrestorefile"
	return 1
}

Shared_Whitelist_Hosts() {
	for sharedhostfile in /jffs/addons/shared-whitelists/shared-*-whitelist; do
		[ ! -f "$sharedhostfile" ] || cat "$sharedhostfile" || return 1
	done | awk '{
		value=tolower($0)
		sub(/^[[:space:]]+/, "", value); sub(/[[:space:]]+$/, "", value)
		if (value == "" || value ~ /^#/ || value ~ /[[:space:]]/) next
		sub(/^https?:\/\//, "", value)
		sub(/[\/?#].*$/, "", value)
		sub(/^.*@/, "", value)
		sub(/:[0-9]+$/, "", value)
		if (value != "") print value
	}' | Normalize_Domain_Input list
}

Refresh_Shared_Whitelist() (
	ipset -q -t list Skynet-SharedWhitelist >/dev/null 2>&1 || return 0
	sharedhosts="$TMP_DIR/shared-hosts.$$"
	Shared_Whitelist_Hosts > "$sharedhosts" || return 1
	Start_Background_Jobs
	sharedindex="0"
	while IFS= read -r sharedhost; do
		sharedindex=$((sharedindex + 1))
		(
			# Cached DNS answers must be inserted explicitly too. Failed lookups
			# leave existing addresses to expire at their original deadline.
			if printf '%s\n' "$sharedhost" | Is_IP; then
				sharedips="$(printf '%s\n' "$sharedhost" | Filter_PrivateIP)" || exit 0
			else
				sharedips="$(Resolve_Normalized_Domain_IP_List "$sharedhost" public 127.0.0.1 "shared-$sharedindex")" || exit 0
			fi
			# Both paths return validated public IPv4 addresses; format them directly.
			for sharedip in $sharedips; do
				printf 'add Skynet-SharedWhitelist %s timeout 86400 comment "SharedHost"\n' "$sharedip"
			done | ipset restore -! || Log error -s "Failed To Refresh Shared Whitelist ($sharedhost)"
		) &
		Wait_Background_Job_Slot 4
	done < "$sharedhosts"
	Wait_Background_Jobs
)

Whitelist_Extra() {
	sharedwhitelist="/jffs/addons/shared-whitelists/shared-Skynet2-whitelist"
	sharedwhitelisttmp="${sharedwhitelist}.tmp.$$"
	{
		printf '%s\n' \
			"ipdeny.com" \
			"www.ipdeny.com" \
			"ipapi.co" \
			"api.db-ip.com" \
			"api.bgpview.io" \
			"asn.ipinfo.app" \
			"www.cloudflare.com" \
			"ip-ranges.amazonaws.com" \
			"api.github.com" \
			"endpoints.office.com" \
			"speedguide.net" \
			"otx.alienvault.com" \
			"github.com" \
			"raw.githubusercontent.com" \
			"iplists.firehol.org" \
			"astrill.com" \
			"strongpath.net" \
			"snbforums.com" \
			"bin.entware.net" \
			"nwsrv-ns1.asus.com"
		printf '%s\n' "$(nvram get firmware_server)"
		printf '%s\n' "$(nvram get ntp_server0)"
		printf '%s\n' "$(nvram get ntp_server1)"
	} > "$sharedwhitelisttmp" || { rm -f "$sharedwhitelisttmp"; return 1; }
	if [ -f "$sharedwhitelist" ] && cmp -s "$sharedwhitelisttmp" "$sharedwhitelist"; then
		rm -f "$sharedwhitelisttmp"
	else
		if ! chmod 644 "$sharedwhitelisttmp" || ! mv -f "$sharedwhitelisttmp" "$sharedwhitelist"; then
			rm -f "$sharedwhitelisttmp"
			return 1
		fi
	fi
}

Fetch_CDN_Whitelist() {
	cdnworkerid="$1"
	cdnworkerlabel="$2"
	cdnworkerformat="$3"
	cdnworkerurl="$4"
	cdnworkerbase="$TMP_DIR/cdn-whitelist.${cdnworkerid}"
	cdnworkerraw="${cdnworkerbase}.raw"
	cdnworkervalues="${cdnworkerbase}.values"
	cdnworkeroutput="${cdnworkerbase}.restore"
	cdnworkerstatus="${cdnworkerbase}.status"
	cdnworkerparsed="0"
	rm -f "$cdnworkerraw" "$cdnworkervalues" "$cdnworkeroutput" "$cdnworkerstatus"

	if Curl_Fetch -o "$cdnworkerraw" "$cdnworkerurl" 2>/dev/null && Contains_IPRange < "$cdnworkerraw"; then
		case "$cdnworkerformat" in
			lines)
				awk '/^(((25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])\.){3}(25[0-5]|(2[0-4]|1[0-9]|[1-9]|)[0-9])(\/(1?[0-9]|2?[0-9]|3?[0-2]))?)([[:space:]]|$)/ { print $1 }' \
					"$cdnworkerraw" > "$cdnworkervalues"
			;;
			embedded)
				# Keep complete tokens so invalid octets, prefixes and IPv6 cannot
				# become a shorter valid IPv4 match during extraction.
				grep -oE '[A-Za-z0-9_:./-]*([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]+)?[A-Za-z0-9_:./-]*' \
					"$cdnworkerraw" > "$cdnworkervalues"
			;;
		esac
		if [ -s "$cdnworkervalues" ] \
			&& Normalize_Public_IPList "$cdnworkervalues" "$cdnworkerraw" \
			&& [ -s "$cdnworkerraw" ]; then
			awk -v label="$cdnworkerlabel" '{
				printf "add Skynet-Whitelist %s comment \"CDN-Whitelist: %s\"\n", $1, label
			}' "$cdnworkerraw" > "$cdnworkeroutput" && [ -s "$cdnworkeroutput" ] && cdnworkerparsed="1"
		fi
	fi
	rm -f "$cdnworkerraw" "$cdnworkervalues"
	if [ "$cdnworkerparsed" = "1" ] && [ -s "$cdnworkeroutput" ]; then
		printf 'current\n' > "$cdnworkerstatus"
		return 0
	fi
	rm -f "$cdnworkeroutput"
	printf 'failed\n' > "$cdnworkerstatus"
	return 1
}

Whitelist_CDN() {
	if Is_Enabled "$cdnwhitelist"; then
		# Fetch providers concurrently, but assemble their validated results in the
		# original provider order. Any failure retains every existing dynamic CDN
		# entry; the four static resolver addresses remain available.
		cdnlist="$TMP_DIR/cdn-whitelist"
		cdnmanifest="${cdnlist}.sources"
		cdnsnapshot="${cdnlist}.old"
		cdnrestore="${cdnlist}.restore"
		cdntransaction="${cdnlist}.transaction"
		cdnstatus="0"
		cdnresult="updated"
		cdnfailedsource=""
		cdntab="$(printf '\t')"
		IFS= read -r officeuuid < /proc/sys/kernel/random/uuid || officeuuid="$$"
		{
			printf '1\tAS714\tlines\thttps://asn.ipinfo.app/api/text/list/AS714\n'
			printf '2\tAS12222\tlines\thttps://asn.ipinfo.app/api/text/list/AS12222\n'
			printf '3\tAS16625\tlines\thttps://asn.ipinfo.app/api/text/list/AS16625\n'
			printf '4\tAS33438\tlines\thttps://asn.ipinfo.app/api/text/list/AS33438\n'
			printf '5\tAS20446\tlines\thttps://asn.ipinfo.app/api/text/list/AS20446\n'
			printf '6\tAS54113\tlines\thttps://asn.ipinfo.app/api/text/list/AS54113\n'
			printf '7\tAS36459\tlines\thttps://asn.ipinfo.app/api/text/list/AS36459\n'
			printf '8\tCloudFlare\tlines\thttps://www.cloudflare.com/ips-v4\n'
			printf '9\tAmazon\tembedded\thttps://ip-ranges.amazonaws.com/ip-ranges.json\n'
			printf '10\tGitHub\tembedded\thttps://api.github.com/meta\n'
			printf '11\tMicrosoft365\tembedded\thttps://endpoints.office.com/endpoints/worldwide?clientrequestid=%s\n' "$officeuuid"
		} > "$cdnmanifest" || return 1

		Start_Background_Jobs
		while IFS="$cdntab" read -r cdnid cdnlabel cdnformat cdnurl; do
			Fetch_CDN_Whitelist "$cdnid" "$cdnlabel" "$cdnformat" "$cdnurl" &
			Wait_Background_Job_Slot 4
		done < "$cdnmanifest"
		Wait_Background_Jobs
		true > "$cdnlist" || return 1
		while IFS="$cdntab" read -r cdnid cdnlabel cdnformat cdnurl; do
			cdnstate=""
			[ ! -s "${cdnlist}.${cdnid}.status" ] || IFS= read -r cdnstate < "${cdnlist}.${cdnid}.status"
			if [ "$cdnstate" != "current" ] \
				|| ! cat "${cdnlist}.${cdnid}.restore" >> "$cdnlist"; then
				cdnstatus="1"
				cdnresult="source"
				cdnfailedsource="$cdnlabel"
				break
			fi
		done < "$cdnmanifest"

		printf '%s\n' \
			'add Skynet-Whitelist 8.8.8.8 comment "CDN-Whitelist: GoogleDNS"' \
			'add Skynet-Whitelist 8.8.4.4 comment "CDN-Whitelist: GoogleDNS"' \
			'add Skynet-Whitelist 1.1.1.1 comment "CDN-Whitelist: CloudFlareDNS"' \
			'add Skynet-Whitelist 1.0.0.1 comment "CDN-Whitelist: CloudFlareDNS"' >> "$cdnlist"

		if [ "$cdnstatus" = "0" ]; then
			if ipset save Skynet-Whitelist > "$cdnsnapshot" 2>/dev/null \
				&& awk '!x[$3]++' "$cdnlist" > "$cdnrestore" \
				&& [ -s "$cdnrestore" ]; then
				# Retain existing ownership and update only the membership difference.
				# A /32 and its host form are equivalent once loaded into hash:net.
				if ! awk '
					function key(value) { sub(/\/32$/, "", value); return value }
					FILENAME == ARGV[1] {
						entry = key($3)
						if (!(entry in wanted)) { wanted[entry] = $0; ordered[++count] = entry }
						next
					}
					$1 == "add" && $2 == "Skynet-Whitelist" {
						entry = key($3)
						present[entry] = 1
						if (index($0, "CDN-Whitelist:") && !(entry in wanted))
							print "del Skynet-Whitelist " $3
					}
					END {
						for (i = 1; i <= count; i++)
							if (!(ordered[i] in present)) print wanted[ordered[i]]
					}
				' "$cdnrestore" "$cdnsnapshot" > "$cdntransaction"; then
					cdnstatus="1"
					cdnresult="apply"
				elif [ ! -s "$cdntransaction" ]; then
					cdnresult="current"
				else
					if Apply_IPSet_File "$cdntransaction" "$cdnsnapshot"; then
						cdnresult="updated"
					else
						cdnstatus="1"
						cdnresult="apply"
					fi
				fi
			else
				cdnstatus="1"
				cdnresult="apply"
			fi
		fi
		rm -f "$cdnlist" "${cdnlist}."*
		[ "$cdnstatus" = "0" ]
	else
		Remove_IPSet_Entries Skynet-Whitelist "CDN-Whitelist" || return 1
	fi
}

Netmask_To_Prefix() {
	# Accept only contiguous dotted IPv4 netmasks.
	printf '%s\n' "$1" | awk -F '.' '
		NF != 4 { exit 1 }
		{
			for (i = 1; i <= 4; i++) {
				if ($i == 255) bits = 8
				else if ($i == 254) bits = 7
				else if ($i == 252) bits = 6
				else if ($i == 248) bits = 5
				else if ($i == 240) bits = 4
				else if ($i == 224) bits = 3
				else if ($i == 192) bits = 2
				else if ($i == 128) bits = 1
				else if ($i == 0) bits = 0
				else exit 1
				if (zero && bits != 0) exit 1
				if (bits != 8) zero = 1
				prefix += bits
			}
			print prefix
		}'
}

Whitelist_VPN() {
	# Build VPN whitelist entries from Merlin's NVRAM. OpenVPN server pools use
	# their configured netmask and remote client endpoints use a /24 network.
	vpnentries="$TMP_DIR/vpn-entries.$$"
	vpnvalidated="$TMP_DIR/vpn-validated.$$"
	vpnrestore="$TMP_DIR/vpn-restore.$$"
	vpnsnapshot="$TMP_DIR/vpn-snapshot.$$"
	true > "$vpnentries" || return 1
	# Enabled server pools are authoritative before their interfaces exist. Use
	# their real netmasks; generic vpn_server keys support older Merlin builds.
	for vpnserver in vpn_server1 vpn_server2; do
		vpnstate="$(nvram get "${vpnserver}_state")"
		[ "$vpnstate" != "0" ] || continue
		vpnsubnet="$(nvram get "${vpnserver}_sn")"
		vpnnetmask="$(nvram get "${vpnserver}_nm")"
		if [ -z "$vpnsubnet" ] && [ "$vpnserver" = "vpn_server1" ]; then
			vpnserver="vpn_server"
			vpnstate="$(nvram get "${vpnserver}_state")"
			[ "$vpnstate" != "0" ] || continue
			vpnsubnet="$(nvram get "${vpnserver}_sn")"
			vpnnetmask="$(nvram get "${vpnserver}_nm")"
		fi
		vpnprefix="$(Netmask_To_Prefix "$vpnnetmask" 2>/dev/null)" || vpnprefix=""
		[ -n "$vpnsubnet" ] && [ -n "$vpnprefix" ] \
			&& printf '%s/%s~nvram: %s\n' "$vpnsubnet" "$vpnprefix" "$vpnserver" >> "$vpnentries"
	done

	# Merlin's resolved endpoint is authoritative. Hostnames are not treated as
	# client networks and startup never performs network lookups for VPN policy.
	for vpnclient in vpn_client1 vpn_client2 vpn_client3 vpn_client4 vpn_client5; do
		vpnendpoint="$(nvram get "${vpnclient}_rip")"
		if ! printf '%s\n' "$vpnendpoint" | Filter_IP >/dev/null; then
			vpnaddress="$(nvram get "${vpnclient}_addr")"
			printf '%s\n' "$vpnaddress" | Filter_IP >/dev/null || continue
			vpnendpoint="$vpnaddress"
		fi
		List_To_Lines "$vpnendpoint" | while IFS= read -r vpnaddress; do
			[ -n "$vpnaddress" ] || continue
			printf '%s.0/24~nvram: %s_addr\n' "${vpnaddress%.*}" "$vpnclient" >> "$vpnentries"
		done
	done
	if [ "$(nvram get wgc_enable)" = "1" ]; then
		vpnendpoint="$(nvram get wgc_ep_addr)"
		printf '%s\n' "$vpnendpoint" | Filter_IP >/dev/null || vpnendpoint=""
		List_To_Lines "$vpnendpoint" | while IFS= read -r vpnaddress; do
			[ -n "$vpnaddress" ] || continue
			printf '%s.0/24~nvram: wgc_ep_addr\n' "${vpnaddress%.*}" >> "$vpnentries"
		done
	fi
	if [ -f "/dev/astrill/openvpn.conf" ]; then
		vpnendpoint="$(awk '$1 == "remote" {print $2; exit}' /dev/astrill/openvpn.conf)"
		printf '%s\n' "$vpnendpoint" | Filter_IP >/dev/null || vpnendpoint=""
		List_To_Lines "$vpnendpoint" | while IFS= read -r vpnaddress; do
			[ -n "$vpnaddress" ] || continue
			printf '%s.0/24~nvram: Astrill_VPN\n' "${vpnaddress%.*}" >> "$vpnentries"
		done
	fi

	# Validate the complete NVRAM result before taking a live snapshot or
	# deleting an old VPN entry. One malformed network aborts the whole refresh.
	vpninvalid="0"
	true > "$vpnvalidated" || { rm -f "$vpnentries" "$vpnrestore" "$vpnsnapshot"; return 1; }
	while IFS='~' read -r vpnnetwork vpnsource; do
		[ -n "$vpnnetwork" ] || continue
		if [ "$vpnnetwork" = "0.0.0.0/0" ] || [ -z "$vpnsource" ] \
			|| ! printf '%s\n' "$vpnnetwork" | Is_IPRange; then
			vpninvalid="1"
			break
		fi
		printf '%s~%s\n' "$vpnnetwork" "$vpnsource" >> "$vpnvalidated" || { vpninvalid="1"; break; }
	done < "$vpnentries"
	if [ "$vpninvalid" = "1" ]; then
		Log error -s "Invalid VPN NVRAM Network Detected - Existing Entries Retained"
		rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"
		return 1
	fi
	awk -F '~' '!seen[$1]++ {print}' "$vpnvalidated" > "$vpnentries" \
		|| { rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"; return 1; }

	ipset save Skynet-Whitelist > "$vpnsnapshot" 2>/dev/null || { rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"; return 1; }
	awk '
		$1 == "add" && $2 == "Skynet-Whitelist" && (index($0, "VPN-Whitelist:") || index($0, "nvram: vpn_")) {
			print "del Skynet-Whitelist " $3
		}' "$vpnsnapshot" > "$vpnrestore" || { rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"; return 1; }
	awk -F '~' '!seen[$1]++ {print}' "$vpnentries" | while IFS='~' read -r vpnnetwork vpnsource; do
		printf 'add Skynet-Whitelist %s comment "VPN-Whitelist: %s"\n' "$vpnnetwork" "$vpnsource"
	done >> "$vpnrestore"
	if [ -s "$vpnrestore" ] && ! Apply_IPSet_File "$vpnrestore" "$vpnsnapshot"; then
		rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"
		return 1
	fi
	rm -f "$vpnentries" "$vpnvalidated" "$vpnrestore" "$vpnsnapshot"
}

Wait_For_Service_Idle() {
	servicewait="0"
	while [ -n "$(nvram get rc_service)" ]; do
		if [ "$servicewait" -ge 30 ]; then
			Log error "Service Manager Busy - Request Not Sent"
			return 1
		fi
		sleep 1
		servicewait=$((servicewait + 1))
	done
}

Request_Service_Restart() {
	Wait_For_Service_Idle || return 1
	service "$1"
	servicerequeststatus="$?"
	printf '\n'
	return "$servicerequeststatus"
}

Dnsmasq_Generation() {
	dnsmasqpid="$(cat /var/run/dnsmasq.pid 2>/dev/null)"
	case "$dnsmasqpid" in ""|*[!0-9]*) return 1 ;; esac
	[ "$(cat "/proc/$dnsmasqpid/comm" 2>/dev/null)" = "dnsmasq" ] || return 1
	awk -v pid="$dnsmasqpid" 'NF >= 22 {print pid ":" $22}' "/proc/$dnsmasqpid/stat" 2>/dev/null
}

Dnsmasq_Domain_Config_Applied() {
	[ -f /etc/dnsmasq.conf ] || return 1
	dnsmasqexpected=""
	if [ -f /jffs/configs/dnsmasq.conf.add ]; then
		dnsmasqexpected="$(sed -n '/# Skynet/p' /jffs/configs/dnsmasq.conf.add)" || return 1
	fi
	dnsmasqactual="$(sed -n '/# Skynet/p' /etc/dnsmasq.conf)" || return 1
	[ "$dnsmasqactual" = "$dnsmasqexpected" ]
}

Restart_Domain_Dnsmasq() {
	dnsmasqrestartpending="1"
	dnsmasqbefore="$(Dnsmasq_Generation)"
	Request_Service_Restart restart_dnsmasq >/dev/null 2>&1 || { Log error "DNS Restart Request Failed"; return 1; }
	# Merlin may return zero for a skipped notification. Require a new daemon
	# and the generated configuration before committing the domain transaction.
	dnsmasqwait="0"
	while [ "$dnsmasqwait" -lt 90 ]; do
		dnsmasqafter="$(Dnsmasq_Generation)"
		if [ -n "$dnsmasqafter" ] && [ "$dnsmasqafter" != "$dnsmasqbefore" ] && Dnsmasq_Domain_Config_Applied; then
			dnsmasqrestartpending="0"
			return 0
		fi
		sleep 1
		dnsmasqwait=$((dnsmasqwait + 1))
	done
	Log error "DNS Restart Not Confirmed - Domain Configuration Not Committed"
	return 1
}

Restore_Domain_Dnsmasq_Config() {
	trap '' INT TERM
	dnsmasqactive="0"
	dnsmasqrestartpending="1"
	dnsmasqrecoverystatus="0"
	dnsmasqrestorepath="${dnsmasqrestore:-${dnsmasqfile}.restore.$$}"
	dnsmasqrestore=""
	dnsmasqrollbackcount=$((${dnsmasqrollbackcount:-0} + 1))
	dnsmasqcurrent="$dnsmasqrecoverydir/current.$dnsmasqrollbackcount"
	dnsmasqcurrenthadfile="0"
	# Roll back tagged Skynet lines only; retain other add-ons' current contents.
	if [ -L "$dnsmasqrecoverydir" ] || [ ! -d "$dnsmasqrecoverydir" ] \
		|| [ "$dnsmasqrestorepath" != "${dnsmasqfile}.restore.$$" ] \
		|| [ -L "$dnsmasqfile" ] || { [ -e "$dnsmasqfile" ] && [ ! -f "$dnsmasqfile" ]; } \
		|| { [ "$dnsmasqhadfile" = "1" ] && { [ -L "$dnsmasqbackup" ] || [ ! -f "$dnsmasqbackup" ]; }; }; then
		dnsmasqrecoverystatus="1"
	elif [ -e "$dnsmasqrestorepath" ] || [ -L "$dnsmasqrestorepath" ] \
		|| ! (umask 077; set -C; : > "$dnsmasqrestorepath") 2>/dev/null; then
		dnsmasqrecoverystatus="1"
	else
		dnsmasqrestore="$dnsmasqrestorepath"
		if [ -f "$dnsmasqfile" ]; then
			dnsmasqcurrenthadfile="1"
			[ ! -e "$dnsmasqcurrent" ] && [ ! -L "$dnsmasqcurrent" ] \
				&& (umask 077; set -C; : > "$dnsmasqcurrent") \
				&& cp -p "$dnsmasqfile" "$dnsmasqcurrent" && cp -p "$dnsmasqcurrent" "$dnsmasqrestore" \
				&& sed '\~# Skynet~d' "$dnsmasqcurrent" > "$dnsmasqrestore" || dnsmasqrecoverystatus="1"
		elif [ "$dnsmasqhadfile" = "1" ]; then
			cp -p "$dnsmasqbackup" "$dnsmasqrestore" && : > "$dnsmasqrestore" || dnsmasqrecoverystatus="1"
		fi
		if [ "$dnsmasqrecoverystatus" = "0" ] && [ "$dnsmasqhadfile" = "1" ]; then
			sed -n '/# Skynet/p' "$dnsmasqbackup" >> "$dnsmasqrestore" || dnsmasqrecoverystatus="1"
		fi
	fi
	if [ "$dnsmasqrecoverystatus" = "0" ]; then
		if [ "$dnsmasqcurrenthadfile" = "1" ]; then
			[ ! -L "$dnsmasqfile" ] && cmp -s "$dnsmasqfile" "$dnsmasqcurrent" || dnsmasqrecoverystatus="1"
		else
			[ ! -e "$dnsmasqfile" ] && [ ! -L "$dnsmasqfile" ] || dnsmasqrecoverystatus="1"
		fi
	fi
	if [ "$dnsmasqrecoverystatus" = "0" ]; then
		if [ "$dnsmasqhadfile" != "1" ] && [ ! -s "$dnsmasqrestore" ]; then
			rm -f "$dnsmasqfile" "$dnsmasqrestore" || dnsmasqrecoverystatus="1"
		else
			mv -f "$dnsmasqrestore" "$dnsmasqfile" || dnsmasqrecoverystatus="1"
		fi
	fi
	if [ -n "$dnsmasqrestore" ]; then
		if rm -f "$dnsmasqrestore"; then dnsmasqrestore=""; else dnsmasqrecoverystatus="1"; fi
	fi
	# Restart only after the merged configuration has been recovered.
	if [ "$dnsmasqrecoverystatus" = "0" ]; then
		Restart_Domain_Dnsmasq || dnsmasqrecoverystatus="1"
	fi
	if [ "$dnsmasqrecoverystatus" != "0" ]; then
		dnsmasqpreserve="1"
		Log error -s "DNS Recovery Failed - Recovery Files Retained ($dnsmasqrecoverydir)"
	fi
	return "$dnsmasqrecoverystatus"
}

Publish_Domain_Dnsmasq_Config() {
	Validate_Rule_Registry "$skynetrules" || return 1
	# Merlin's dnsmasq adds current answers for the configured domain and all of
	# its subdomains to the matching dynamic IPSet. Rows are grouped to keep the
	# persistent custom configuration compact.
	dnsmasqfile="/jffs/configs/dnsmasq.conf.add"
	dnsmasqtmp="${dnsmasqfile}.tmp.$$"
	# A domain rollback may publish again; never overwrite an earlier snapshot.
	dnsmasqrecoverycount=$((${dnsmasqrecoverycount:-0} + 1))
	dnsmasqrecoverydir="$TMP_DIR/dnsmasq-recovery.$$.$dnsmasqrecoverycount"
	dnsmasqbackup="$dnsmasqrecoverydir/dnsmasq.conf.add"
	dnsmasqrestore="${dnsmasqfile}.restore.$$"
	dnsmasqwhitelist="$TMP_DIR/dnsmasq-whitelist.$$"
	dnsmasqblacklist="$TMP_DIR/dnsmasq-blacklist.$$"
	dnsmasqsharedhosts="$TMP_DIR/dnsmasq-shared.$$"
	dnsmasqcandidates="$TMP_DIR/dnsmasq-candidates.$$"
	[ ! -L "$dnsmasqfile" ] || return 1
	dnsmasqhadfile="0"
	if [ -f "$dnsmasqfile" ]; then
		dnsmasqhadfile="1"
		sed '\~# Skynet~d' "$dnsmasqfile" > "$dnsmasqtmp" || return 1
	else
		true > "$dnsmasqtmp" || return 1
	fi
	true > "$dnsmasqcandidates" || return 1
	Shared_Whitelist_Hosts > "$dnsmasqsharedhosts" || return 1

	awk -F '\t' '$1 == "R2" && $3 == "whitelist" && $4 == "domain" && $7 == "enabled" {print $5}' "$skynetrules" >> "$dnsmasqcandidates" 2>/dev/null \
		|| { rm -f "$dnsmasqtmp" "$dnsmasqwhitelist" "$dnsmasqblacklist" "$dnsmasqcandidates"; return 1; }
	Normalize_Domain_List "$dnsmasqcandidates" > "$dnsmasqwhitelist" || return 1
	if ! sort -u "$dnsmasqwhitelist" > "${dnsmasqwhitelist}.sorted" \
		|| ! mv -f "${dnsmasqwhitelist}.sorted" "$dnsmasqwhitelist"; then
		rm -f "$dnsmasqtmp" "$dnsmasqwhitelist" "${dnsmasqwhitelist}.sorted" "$dnsmasqblacklist" "$dnsmasqcandidates"
		return 1
	fi
	awk -F '\t' '$1 == "R2" && $3 == "ban" && $4 == "domain" && $7 == "enabled" {print $5}' "$skynetrules" 2>/dev/null \
		| awk 'NF && !seen[tolower($0)]++ {print tolower($0)}' > "$dnsmasqblacklist" \
		|| { rm -f "$dnsmasqtmp" "$dnsmasqwhitelist" "$dnsmasqblacklist" "$dnsmasqcandidates"; return 1; }
	for dnsmasqset in Skynet-SharedWhitelist Skynet-WhitelistDomains Skynet-BlacklistDomains; do
		case "$dnsmasqset" in
			Skynet-SharedWhitelist) dnsmasqsource="$dnsmasqsharedhosts" ;;
			Skynet-WhitelistDomains) dnsmasqsource="$dnsmasqwhitelist" ;;
			*) dnsmasqsource="$dnsmasqblacklist" ;;
		esac
		awk -v setname="$dnsmasqset" '
			BEGIN { suffix = "/" setname " # Skynet" }
			NF {
				# Keep grouped directives within the 1 KiB dnsmasq line buffer.
				if (count && length(line) + 1 + length($0) + length(suffix) > 1023) {
					print line suffix
					line = ""
					count = 0
				}
				line = line (count == 0 ? "ipset=/" : "/") $0
				count++
				if (count == 20) {
					print line suffix
					line = ""
					count = 0
				}
			}
			END { if (count) print line suffix }
		' "$dnsmasqsource" >> "$dnsmasqtmp" \
			|| { rm -f "$dnsmasqtmp" "$dnsmasqwhitelist" "$dnsmasqblacklist" "$dnsmasqcandidates"; return 1; }
	done
	rm -f "$dnsmasqwhitelist" "$dnsmasqblacklist" "$dnsmasqcandidates" "$dnsmasqsharedhosts"
	if [ -f "$dnsmasqfile" ] && cmp -s "$dnsmasqtmp" "$dnsmasqfile"; then
		rm -f "$dnsmasqtmp"
		# A previous failed recovery can leave these bytes on disk without a
		# successful service reload. Do not report an unchanged retry as applied.
		if [ "${dnsmasqrestartpending:-0}" = "1" ] || ! Dnsmasq_Domain_Config_Applied; then
			Restart_Domain_Dnsmasq || return 1
		fi
		return 0
	fi
	# Validate the complete candidate before replacing the live custom file. If
	# dnsmasq rejects the published file, restore Skynet's previous directives.
	if ! dnsmasq --test --conf-file="$dnsmasqtmp" >/dev/null 2>&1 \
		|| ! chmod 644 "$dnsmasqtmp" || ! mkdir -m 700 "$dnsmasqrecoverydir"; then return 1; fi
	if [ "$dnsmasqhadfile" = "1" ]; then
		cp -f "$dnsmasqfile" "$dnsmasqbackup" || return 1
	else
		true > "$dnsmasqrecoverydir/absent" || return 1
	fi
	# Record ownership before the rename so EXIT cleanup covers the whole window.
	dnsmasqactive="1"
	if ! mv -f "$dnsmasqtmp" "$dnsmasqfile"; then
		dnsmasqactive="0"
		return 1
	fi
	if Restart_Domain_Dnsmasq; then
		dnsmasqactive="0"
		dnsmasqtmp=""
		return 0
	else
		Restore_Domain_Dnsmasq_Config
		Set_Cleanup_Traps
		rm -f "$dnsmasqtmp" "$dnsmasqrestore"
		return 1
	fi
}

Whitelist_Shared() {
	Whitelist_Extra || return 1
	# NVRAM stores these as whitespace-separated resolver pairs.
	# shellcheck disable=SC2046
	set -- $(nvram get wan_dns)
	sharedwandns1="${1:-}"
	sharedwandns2="${2:-}"
	# shellcheck disable=SC2046
	set -- $(nvram get wan0_dns)
	sharedwan0dns1="${1:-}"
	sharedwan0dns2="${2:-}"
	# shellcheck disable=SC2046
	set -- $(nvram get wan0_xdns)
	sharedwan0xdns1="${1:-}"
	sharedwan0xdns2="${2:-}"
	echo "add Skynet-Whitelist $(nvram get wan0_ipaddr) comment \"nvram: wan0_ipaddr\"
	add Skynet-Whitelist $(LAN_CIDR_Lookup "$(nvram get "lan_ipaddr")") comment \"nvram: lan_ipaddr\"
	add Skynet-Whitelist $(nvram get wan_dns1_x) comment \"nvram: wan_dns1_x\"
	add Skynet-Whitelist $(nvram get wan_dns2_x) comment \"nvram: wan_dns2_x\"
	add Skynet-Whitelist $(nvram get wan0_dns1_x) comment \"nvram: wan0_dns1_x\"
	add Skynet-Whitelist $(nvram get wan0_dns2_x) comment \"nvram: wan0_dns2_x\"
	add Skynet-Whitelist $sharedwandns1 comment \"nvram: wan_dns\"
	add Skynet-Whitelist $sharedwandns2 comment \"nvram: wan_dns\"
	add Skynet-Whitelist $sharedwan0dns1 comment \"nvram: wan0_dns\"
	add Skynet-Whitelist $sharedwan0dns2 comment \"nvram: wan0_dns\"
	add Skynet-Whitelist $sharedwan0xdns1 comment \"nvram: wan0_xdns\"
	add Skynet-Whitelist $sharedwan0xdns2 comment \"nvram: wan0_xdns\"
	add Skynet-Whitelist 192.30.252.0/22 comment \"nvram: GitHub Content Server\"
	add Skynet-Whitelist 127.0.0.0/8 comment \"nvram: Localhost\"" | tr -d "\t" | Filter_IPLine | ipset restore -! 2>/dev/null

	if [ "$(uname -o)" = "ASUSWRT-Merlin" ]; then dotvar="dnspriv_rulelist"; else dotvar="stubby_dns"; fi
	for ip in $(nvram get "$dotvar" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}'); do
		echo "add Skynet-Whitelist $ip comment \"nvram: $dotvar\""
	done | ipset restore -!
	if [ -f "/jffs/dnscrypt/public-resolvers.md" ] && [ -f "/jffs/dnscrypt/relays.md" ]; then
		grep -hoE '^sdns:.*' /jffs/dnscrypt/public-resolvers.md /jffs/dnscrypt/relays.md | sed "s~'~~g;s~sdns://~~g;s~-~+~g;s~_~/~g" | while read -r stamp; do
			case "$((${#stamp} % 4))" in
				0) stamppadding="" ;;
				2) stamppadding="==" ;;
				3) stamppadding="=" ;;
				*) continue ;;
			esac
			printf '%s%s\n' "$stamp" "$stamppadding" | openssl enc -base64 -d -A
		done | strings | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '{printf "add Skynet-Whitelist %s comment \"nvram: DNSCrypt Stamp\"\n", $1 }' | ipset restore -!
	fi
	if [ -f "/opt/var/lib/unbound/root.hints" ]; then
		grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' /opt/var/lib/unbound/root.hints \
			| awk '{printf "add Skynet-Whitelist %s comment \"nvram: Root DNS Server\"\n", $1 }' | ipset restore -!
	fi
	Publish_Domain_Dnsmasq_Config || return 1
	Refresh_Shared_Whitelist || return 1
}

#############################
#- Statistics And WebUI Data -#
#############################

Escape_JS() {
	# Generated data is embedded inside single-quoted JavaScript strings. Escape
	# backslashes and quotes here so log content cannot break the output script.
	awk '
		BEGIN { quote = sprintf("%c", 39); first = 1 }
		function escape(value, i, char, output) {
			output = ""
			for (i = 1; i <= length(value); i++) {
				char = substr(value, i, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return output
		}
		{
			if (!first) printf "\\n"
			printf "%s", escape($0)
			first = 0
		}
	'
}

Write_Stats_ToJS() {
	if [ -f "$1" ]; then
		jsvalue="$(Escape_JS < "$1")" || return 1
	else
		jsvalue="$(printf '%s' "$1" | Escape_JS)" || return 1
	fi
	printf "function %s() {\n\tdocument.getElementById(\"%s\").innerHTML = '%s'\n}\n\n" "$3" "$4" "$jsvalue" >> "$2"
}

Write_Data_ToJS() {
	# Input rows use '~' as an internal delimiter. Each requested variable maps
	# to the next column. One awk process emits every array while the input is in
	# memory, avoiding a separate file scan and process for every column.
	jsinputfile="$1"
	jsoutputfile="$2"
	shift 2
	jsvars=""
	for jsvar in "$@"; do
		jsvars="${jsvars}${jsvars:+~}${jsvar}"
	done
	[ -n "$jsvars" ] || return 0
	awk -F "~" -v names="$jsvars" '
		BEGIN {
			quote = sprintf("%c", 39)
			columns = split(names, variable, "~")
		}
		function escape(value, j, char, output) {
			output = ""
			for (j = 1; j <= length(value); j++) {
				char = substr(value, j, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return output
		}
		{
			for (column = 1; column <= columns; column++)
				value[column, NR] = escape($column)
		}
		END {
			for (column = 1; column <= columns; column++) {
				print "var " variable[column] ";"
				print variable[column] " = [];"
				printf "%s.unshift(", variable[column]
				if (NR == 0) printf "%s%s", quote, quote
				for (row = 1; row <= NR; row++) {
					if (row > 1) printf ", "
					printf "%s%s%s", quote, value[column, row], quote
				}
				print ");\n"
			}
		}
	' "$jsinputfile" >> "$jsoutputfile" || return 1
	unset "jsvars" "jsvar"
}

History_Stats_Summary() {
	# Keep the compact renderer contract: events~unique remote IPs~first~last.
	# SQLite formats the two local timestamps in the same read; no staging file
	# or separate date processes are needed for this single bounded row.
	if [ "$#" -gt 0 ]; then
		historystatssummary="$1"
	else
		historystatssummary="$(History_Read "SELECT count(*),count(DISTINCT CASE WHEN kind IN (1,3,5) THEN src WHEN kind=2 THEN dst END),coalesce(strftime('%m %d %H:%M:%S',min(ts),'unixepoch','localtime'),''),coalesce(strftime('%m %d %H:%M:%S',max(ts),'unixepoch','localtime'),'') FROM events;")" || return 1
	fi
	printf '%s\n' "$historystatssummary" | awk -F '\t' '
		function stamp(value, part) {
			if (value == "") return ""
			split(value, part, " ")
			return substr("JanFebMarAprMayJunJulAugSepOctNovDec", (part[1] - 1) * 3 + 1, 3) sprintf(" %2d ", part[2]) part[3]
		}
		NF == 4 { print $1 "~" $2 "~" stamp($3) "~" stamp($4); valid = 1 }
		END { if (!valid) exit 1 }
	'
}

History_Stats_Index() {
	# One read transaction fixes the report boundary. Summary and the small
	# activity prefix precede grouped data, keeping the main AWK loop unchanged.
	historystatsprotocol=""
	case "$statsindexproto" in
		"") ;;
		TCP) historystatsprotocol=" AND proto=6" ;;
		UDP) historystatsprotocol=" AND proto=17" ;;
		ICMP) historystatsprotocol=" AND proto=1" ;;
		*) return 2 ;;
	esac
	statsactivityuntil="$(date +%s)"
	statsactivityfrom="$((statsactivityuntil - 86400))"
	statsactivityclock="$(date -d "@$statsactivityfrom" '+%M %S')" || return 1
	statsactivitybase="$(printf '%s\n' "$statsactivityclock" | awk -v epoch="$statsactivityfrom" '{printf "%.0f",epoch-$1*60-$2}')"
	statsactivitybuckets="$(((statsactivityuntil - statsactivitybase + 3599) / 3600))"
	if [ "$1" = "webui" ]; then
		# The WebUI uses the date span. Separate MIN and MAX lookups use the time index.
		historystatsquery="BEGIN; SELECT '', '', coalesce(strftime('%m %d %H:%M:%S',(SELECT min(ts) FROM events),'unixepoch','localtime'),''),coalesce(strftime('%m %d %H:%M:%S',(SELECT max(ts) FROM events),'unixepoch','localtime'),'');"
	else
		historystatsquery="BEGIN; SELECT count(*),count(DISTINCT CASE WHEN kind IN (1,3,5) THEN src WHEN kind=2 THEN dst END),coalesce(strftime('%m %d %H:%M:%S',min(ts),'unixepoch','localtime'),''),coalesce(strftime('%m %d %H:%M:%S',max(ts),'unixepoch','localtime'),'') FROM events;"
	fi
	# Exact rolling boundaries retain partial first/current hours and protocol filtering.
	historystatsquery="$historystatsquery WITH RECURSIVE buckets(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM buckets WHERE $statsactivitybase+(n+1)*3600<$statsactivityuntil), activity AS (SELECT CAST((ts-$statsactivitybase)/3600 AS INTEGER) AS bucket,kind,count(*) AS hits FROM events WHERE ts>=$statsactivityfrom AND ts<$statsactivityuntil$historystatsprotocol GROUP BY 1,2) SELECT strftime('%H',$statsactivitybase+n*3600,'unixepoch','localtime'),coalesce(sum(CASE kind WHEN 1 THEN hits END),0),coalesce(sum(CASE kind WHEN 2 THEN hits END),0),coalesce(sum(CASE kind WHEN 3 THEN hits END),0),coalesce(sum(CASE kind WHEN 4 THEN hits END),0),coalesce(sum(CASE kind WHEN 5 THEN hits END),0) FROM buckets LEFT JOIN activity ON bucket=n GROUP BY n ORDER BY n;"
	# Destination charts share one aggregation, retaining separate first/last IDs
	# for HTTP and other traffic as well as the complete destination totals.
	historystatsquery="$historystatsquery SELECT 'outbound-destinations',dst,count(*),min(id),max(id),count(CASE WHEN dport IN (80,443) THEN 1 END),min(CASE WHEN dport IN (80,443) THEN id END),max(CASE WHEN dport IN (80,443) THEN id END),count(CASE WHEN dport IS NULL OR dport NOT IN (80,443) THEN 1 END),min(CASE WHEN dport IS NULL OR dport NOT IN (80,443) THEN id END),max(CASE WHEN dport IS NULL OR dport NOT IN (80,443) THEN id END) FROM events NOT INDEXED WHERE kind=2$historystatsprotocol GROUP BY dst;"
	for historystatsdataset in inbound-src inbound-dpt inbound-spt outbound-src invalid-src iot-dst firewall-src; do
		# CLI reports retain disabled categories for historical searches.
		if [ "$1" = "webui" ]; then
			case "$historystatsdataset" in
				invalid-src) Is_Enabled "$loginvalid" || continue ;;
				iot-dst) Is_Enabled "$iotblocked" || continue ;;
				firewall-src) Is_Enabled "$logfirewall" || continue ;;
			esac
		fi
		case "$historystatsdataset" in
			inbound-src) historystatscolumn="src"; historystatswhere="kind=1" ;;
			inbound-dpt) historystatscolumn="dport"; historystatswhere="kind=1 AND dport IS NOT NULL" ;;
			inbound-spt) historystatscolumn="sport"; historystatswhere="kind=1 AND sport IS NOT NULL" ;;
			outbound-src) historystatscolumn="src"; historystatswhere="kind=2" ;;
			invalid-src) historystatscolumn="src"; historystatswhere="kind=3" ;;
			iot-dst) historystatscolumn="dst"; historystatswhere="kind=4" ;;
			firewall-src) historystatscolumn="src"; historystatswhere="kind=5" ;;
		esac
		# Full-history totals use sequential reads; address indexes remain for searches.
		historystatsquery="$historystatsquery SELECT '$historystatsdataset',$historystatscolumn,count(*),min(id),max(id) FROM events NOT INDEXED WHERE $historystatswhere$historystatsprotocol GROUP BY $historystatscolumn;"
	done
	History_Read "$historystatsquery COMMIT;" > "$TMP_DIR/history-index.$$" || return 1
	{
		IFS= read -r historystatssummary || return 1
		History_Stats_Summary "$historystatssummary" > "$statsindexpath/summary.txt" || return 1
		true > "$TMP_DIR/history-activity.$$" || return 1
		historystatsbucket="0"
		while [ "$historystatsbucket" -lt "$statsactivitybuckets" ]; do
			IFS= read -r historystatsactivity || return 1
			printf '%s\n' "$historystatsactivity" >> "$TMP_DIR/history-activity.$$" || return 1
			historystatsbucket="$((historystatsbucket+1))"
		done
		# Shell read consumes exactly the prefix; AWK receives the remaining rows.
		awk -F '\t' -v path="$statsindexpath" '
			function ip(n) { return int(n/16777216) "." int(n/65536)%256 "." int(n/256)%256 "." n%256 }
			NF==5 { value=($1 ~ /-(dpt|spt)$/ ? $2 : ip($2)); print value "\t" $3 "\t" $4 "\t" $5 > path "/" $1 ".txt" }
			NF==11 && $1=="outbound-destinations" {
				value=ip($2)
				print value "\t" $3 "\t" $4 "\t" $5 > path "/outbound-all-dst.txt"
				if ($6>0) print value "\t" $6 "\t" $7 "\t" $8 > path "/outbound-http-dst.txt"
				if ($9>0) print value "\t" $9 "\t" $10 "\t" $11 > path "/outbound-dst.txt"
			}
		' || return 1
	} < "$TMP_DIR/history-index.$$"
	awk -F '~' '$3 != "" {print $3 " To " $4}' "$statsindexpath/summary.txt" > "$statsindexpath/span.txt" || return 1
	awk -F '\t' '{ h=$1+0; printf "%d%s~%d~%d~%d~%d~%d\n",h%12 ? h%12 : 12,h<12 ? "am" : "pm",$2,$3,$4,$5,$6 }' "$TMP_DIR/history-activity.$$" > "$statsindexpath/activity.txt" || return 1
	true > "$statsindexpath/.history-index" || return 1
	rm -f "$TMP_DIR/history-index.$$" "$TMP_DIR/history-activity.$$"
}

Build_Stats_Log_Index() {
	# Build compact indexes from one database snapshot for CLI and WebUI reports.
	statsindexpath="$2"
	statsindexproto="$3"
	for statsindexfile in inbound-src inbound-dpt inbound-spt outbound-src outbound-dst outbound-all-dst outbound-http-dst invalid-src iot-dst firewall-src activity span summary; do
		true > "${statsindexpath}/${statsindexfile}.txt" || return 1
	done
	rm -f "${statsindexpath}/.history-index"
	History_Ready || return 1
	History_Stats_Index "$4"
}

Extract_Stats_Values() {
	# Read value/count/first/last rows from the prepared database indexes.
	statsextractsource="$1"
	statsextractmode="$5"
	statsextractlimit="$6"
	[ -f "${statsextractsource%/*}/.history-index" ] || return 1
	statsextracttmp="$TMP_DIR/stats-extract.$$"
	statsextractstatus="0"
	case "$statsextractmode" in
		top) awk -F '\t' '{printf "%7d %s\n",$2,$1}' "$statsextractsource" > "$statsextracttmp" && sort -nr "$statsextracttmp" > "$statsextracttmp.sorted" || statsextractstatus="1" ;;
		oldest) sort -t "$(printf '\t')" -k3,3n "$statsextractsource" > "$statsextracttmp" && cut -f1 "$statsextracttmp" > "$statsextracttmp.sorted" || statsextractstatus="1" ;;
		recent) sort -t "$(printf '\t')" -k4,4nr "$statsextractsource" > "$statsextracttmp" && cut -f1 "$statsextracttmp" > "$statsextracttmp.sorted" || statsextractstatus="1" ;;
		*) statsextractstatus="1" ;;
	esac
	if [ "$statsextractstatus" = "0" ]; then head -n "$statsextractlimit" "$statsextracttmp.sorted" || statsextractstatus="1"; fi
	rm -f "$statsextracttmp" "$statsextracttmp.sorted"
	return "$statsextractstatus"
}

Print_Stats_Rule_Reasons() {
	# Detail caches are scoped to one stats request and contain all owners.
	awk -F '\t' -v ip="$1" -v target="$2" -v now="$(date +%s)" '
		$1 == ip && $2 == target {
			reason = $3
			if (NF == 4 && $4 > 0) {
				seconds = $4 - now
				if (seconds <= 0) reason = reason "; Expired"
				else if (seconds >= 86400) reason = reason sprintf("; %dd %dh remaining", int(seconds / 86400), int(seconds / 3600) % 24)
				else if (seconds >= 3600) reason = reason sprintf("; %dh %dm remaining", int(seconds / 3600), int(seconds / 60) % 60)
				else reason = reason sprintf("; %dm %ds remaining", int(seconds / 60), seconds % 60)
			}
			print reason
		}' "$3"
}

Print_Stats_Rule_Explanation() {
	# Match all automatic, domain, user and temporary components. These flags
	# describe rule membership, not a claim about every possible traffic path.
	statsipwhitelisted="0"
	statsipbanned="0"
	IP_Is_Whitelisted "$1" && statsipwhitelisted="1"
	IP_Is_Banned "$1" && statsipbanned="1"
	case "$statsipwhitelisted:$statsipbanned" in
		1:1) echo "[i] Whitelist Match Takes Precedence - Matching Bans Are Not Enforced" ;;
		1:0) echo "[i] Matching Skynet Whitelist Rule" ;;
		0:1) echo "[i] Matching Skynet Ban Rule" ;;
		0:0) echo "[i] No Matching Skynet IP Rule" ;;
	esac
	if [ "$statsipwhitelisted" = "1" ]; then
		echo
		Red "Whitelist Reasons;"
		Print_Stats_Rule_Reasons "$1" whitelist "$2" || return 1
	fi
	if [ "$statsipbanned" = "1" ]; then
		echo
		Red "Ban Reasons;"
		Print_Stats_Rule_Reasons "$1" ban "$2" || return 1
	fi
}

Build_Stats_Ban_Reason_Cache() {
	# Stream each metadata source once for the complete requested IP batch. The
	# Optional detail rows contain IP, target, full reason and, for temporary
	# owners, an expiry epoch. Compact chart reasons retain their precedence.
	statsreasonrequests="$1"
	statsreasonsource="$2"
	statsreasonoutput="$3"
	statsreasondetails="${4:-}"
	: > "$statsreasonoutput" || return 1
	[ -z "$statsreasondetails" ] || : > "$statsreasondetails" || return 1
	[ -r "$statsreasonrequests" ] || return 1
	[ -s "$statsreasonrequests" ] || return 0
	statsreasonindex=""
	if Rule_Reason_Index_Is_Current; then statsreasonindex="$RULE_REASON_INDEX"
	elif Build_Rule_Reason_Index "$skynetrules"; then statsreasonindex="$ruleindexstage"
	else rm -f "$ruleindexstage"; return 1; fi
	statsreasondomains="$rulestatusmanifest"
	[ -e "$statsreasondomains" ] || statsreasondomains="/dev/null"

	awk -v requests="$statsreasonrequests" -v domainstatus="$statsreasondomains" -v domaincache="${skynetloc}/lists/rules" \
		-v reasonindex="$statsreasonindex" -v details="$statsreasondetails" -v now="$(date +%s)" '
		function ip_number(ip, octets) {
			split(ip, octets, ".")
			return octets[1] * 16777216 + octets[2] * 65536 + octets[3] * 256 + octets[4]
		}
		function entry_reason(position, reason) {
			position = index($0, "comment \"")
			if (!position) return ""
			reason = substr($0, position + 9)
			sub(/\"$/, "", reason)
			sub(/^ +| +$/, "", reason)
			return reason
		}
		function add_reason(address, reason) {
			if (reason == "") reason = "Manual Rule"
			if (user_reason[address] == "") user_reason[address] = reason
			else if (!index(", " user_reason[address] ", ", ", " reason ",")) user_reason[address] = user_reason[address] ", " reason
		}
		function detail(ip, target, reason, expires) {
			if (details != "") printf "%s\t%s\t%s%s\n", ip, target, reason, (expires > 0 ? "\t" expires : "") > details
		}
		function match_range(address, reason, automatic, target, fullreason, expires, cidr, prefix, key, ip, matches, total, j) {
			split(address, cidr, "/")
			prefix = cidr[2] + 0
			if (prefix < 0 || prefix > 32) return
			# Index only requested IPs, once per encountered prefix. Streaming ranges
			# keeps memory independent of the number of imported or automatic rules.
			if (!(prefix in indexed)) {
				for (ip in wanted) {
					key = prefix SUBSEP int(wanted[ip] / divisor[prefix])
					network_ips[key] = network_ips[key] " " ip
				}
				indexed[prefix] = 1
			}
			key = prefix SUBSEP int(ip_number(cidr[1]) / divisor[prefix])
			if (!(key in network_ips)) return
			total = split(network_ips[key], matches, " ")
			for (j = 1; j <= total; j++) {
				ip = matches[j]
				detail(ip, target, fullreason, expires)
				if (target != "ban") continue
				if (automatic) {
					if (!resolved[ip]) { result[ip] = reason; resolved[ip] = 1 }
				} else if (!(ip in user_range_reason)) user_range_reason[ip] = reason "*"
			}
		}
		BEGIN {
			divisor[32] = 1
			for (i = 31; i >= 0; i--) divisor[i] = divisor[i + 1] * 2
			while ((readstatus = (getline ip < requests)) > 0) {
				if (ip != "" && !(ip in wanted)) {
					wanted[ip] = ip_number(ip)
					order[++count] = ip
				}
			}
			close(requests)
			if (readstatus < 0) { failed = 1; exit 1 }
		}
		$1 == "add" && $2 == "Skynet-Blacklist" && ($3 in wanted) {
			reason = entry_reason()
			detail($3, "ban", (reason == "" ? "Automatic Rule" : reason) " [" $3 "]")
			if (!resolved[$3]) { result[$3] = reason; resolved[$3] = 1 }
			next
		}
		$1 == "add" && ($2 == "Skynet-BlockedRanges" || (details != "" && $2 == "Skynet-Whitelist")) {
			split($3, cidr, "/")
			address = $3; if (cidr[2] == "") address = address "/32"
			reason = entry_reason()
			compactreason = reason
			if (cidr[2] != "" && cidr[2] < 32 && index($0, "comment \"")) compactreason = reason "*"
			match_range(address, compactreason, 1,
				$2 == "Skynet-Whitelist" ? "whitelist" : "ban",
				(reason == "" ? "Automatic Rule" : reason) " [" $3 "]")
		}
		END {
			if (failed) exit 1
			while ((readstatus = (getline line < reasonindex)) > 0) {
				n = split(line, field, "\t")
				if (n != 8 || field[1] != "R2I") continue
				if (field[2] != "ban" && (details == "" || field[2] != "whitelist")) continue
				if (field[7] > 0 && field[7] <= now) continue
				address = field[4]; reason = field[5]
				fullreason = reason " [" address "; " field[6] "; " (field[7] > 0 ? "Temporary" : "Permanent") "]"
				if (field[3] == "range") match_range(address, reason, 0, field[2], fullreason, field[7])
				else {
					sub(/\/32$/, "", address)
					if (address in wanted) {
						detail(address, field[2], fullreason, field[7])
						if (field[2] == "ban") add_reason(address, reason)
					}
				}
			}
			close(reasonindex)
			if (readstatus < 0) exit 1
			while ((readstatus = (getline line < domainstatus)) > 0) {
				split(line, field, "\t")
				if (field[1] != "D2") continue
				if (field[2] != "ban" && (details == "" || field[2] != "whitelist")) continue
				if (field[4] != "current" && field[4] != "cached") continue
				cachefile = domaincache "/" field[11]
				while ((cachestatus = (getline address < cachefile)) > 0) {
					if (!(address in wanted)) continue
					detail(address, field[2], "Domain: " field[3] " [" address "]")
					if (field[2] != "ban") continue
					if (domain_reason[address] == "") domain_reason[address] = "Domain: " field[3]
					else domain_reason[address] = domain_reason[address] ", " field[3]
				}
				close(cachefile)
				if (cachestatus < 0) exit 1
			}
			close(domainstatus)
			if (readstatus < 0) exit 1
			for (i = 1; i <= count; i++) {
				ip = order[i]
				if (result[ip] == "" && user_reason[ip] != "") result[ip] = user_reason[ip]
				if (result[ip] == "" && (ip in user_range_reason)) result[ip] = user_range_reason[ip]
				if (result[ip] == "" && domain_reason[ip] != "") result[ip] = domain_reason[ip]
				print ip "~" result[ip]
			}
		}
	' "$statsreasonsource" > "$statsreasonoutput"
	statsreasonstatus="$?"
	[ "$statsreasonindex" = "$RULE_REASON_INDEX" ] || [ "$statsreasonindex" = "/dev/null" ] || rm -f "$statsreasonindex"
	return "$statsreasonstatus"
}

Build_Stats_Country_Cache() {
	# Persistent cache contract: IP~country code~last checked~last used. DB-IP's
	# free API accepts 32 addresses per request, avoiding one network round-trip
	# per chart row. Stale values remain usable when the provider is unavailable.
	statscountryrequests="$1"
	statscountryoutput="$2"
	statsgeocache="${skynetloc}/lists/.geoip"
	statsgeotmp="${statsgeocache}.tmp.$$"
	statsgeowork="$TMP_DIR/geo-work.$$"
	statsgeomissing="$TMP_DIR/geo-missing.$$"
	statsgeobatches="$TMP_DIR/geo-batches.$$"
	statsgeonew="$TMP_DIR/geo-new.$$"
	statsgeoresponse="$TMP_DIR/geo-response.$$"
	statsgeonow="$(date +%s)"
	statsgeostatus="0"
	statsgeosource="$statsgeocache"
	[ -f "$statsgeosource" ] || statsgeosource="/dev/null"

	true > "$statscountryoutput" || return 1
	Is_Enabled "$lookupcountry" || return 0
	[ -r "$statscountryrequests" ] && mkdir -p "${skynetloc}/lists" || return 1
	awk -F '~' -v requests="$statscountryrequests" -v now="$statsgeonow" '
		BEGIN {
			while ((getline ip < requests) > 0) if (ip != "") wanted[ip] = 1
			close(requests)
		}
		$1 ~ /^[0-9.]+$/ && $2 ~ /^[A-Z][A-Z]$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ {
			if ($1 in wanted) $4 = now
			if (($1 in wanted) || now - $4 <= 2592000) print $1 "~" $2 "~" $3 "~" $4
		}' "$statsgeosource" > "$statsgeowork" || statsgeostatus="1"
	awk -F '~' -v cache="$statsgeowork" -v now="$statsgeonow" '
		BEGIN {
			while ((getline line < cache) > 0) {
				split(line, field, "~")
				checked[field[1]] = field[3]
			}
			close(cache)
		}
		NF && (!( $1 in checked) || now - checked[$1] >= 604800) && !seen[$1]++ { print $1 }
	' "$statscountryrequests" > "$statsgeomissing" || statsgeostatus="1"
	awk '
		{
			batch = batch (batch == "" ? "" : ",") $1
			if (++count == 32) { print batch; batch = ""; count = 0 }
		}
		END { if (batch != "") print batch }
	' "$statsgeomissing" > "$statsgeobatches" || statsgeostatus="1"
	true > "$statsgeonew" || statsgeostatus="1"
	true > "$statsgeoresponse" || statsgeostatus="1"
	while IFS= read -r statsgeobatch; do
		[ "$statsgeostatus" = "0" ] || break
		[ -n "$statsgeobatch" ] || continue
		if Curl_Lookup "https://api.db-ip.com/v2/free/${statsgeobatch}/countryCode" > "$statsgeoresponse" 2>/dev/null; then
			case "$statsgeobatch" in
				*,*)
					awk -v now="$statsgeonow" '
						/^[[:space:]]*"[0-9][0-9.]*"[[:space:]]*:[[:space:]]*"[A-Z][A-Z]"/ {
							ip=$0; sub(/^[[:space:]]*"/, "", ip); sub(/".*/, "", ip)
							code=$0; sub(/^[^:]*:[[:space:]]*"/, "", code); sub(/".*/, "", code)
							if (!seen[ip]++) print ip "~" code "~" now "~" now
						}' "$statsgeoresponse" >> "$statsgeonew" || statsgeostatus="1"
				;;
				*)
					statsgeocode="$(tr -d '\r\n' < "$statsgeoresponse")" || statsgeostatus="1"
					case "$statsgeocode" in
						[A-Z][A-Z]) printf '%s~%s~%s~%s\n' "$statsgeobatch" "$statsgeocode" "$statsgeonow" "$statsgeonow" >> "$statsgeonew" || statsgeostatus="1" ;;
					esac
				;;
			esac
		fi
	done < "$statsgeobatches"
	awk -F '~' -v fresh="$statsgeonew" '
		BEGIN {
			while ((getline line < fresh) > 0) {
				split(line, field, "~")
				new[field[1]] = line
				order[++count] = field[1]
			}
			close(fresh)
		}
		!($1 in new) { print }
		END { for (i = 1; i <= count; i++) print new[order[i]] }
	' "$statsgeowork" > "$statsgeotmp" || statsgeostatus="1"
	# Publish an empty snapshot as well so entries unused for 30 days are actually
	# pruned when no current chart IP needs country enrichment.
	awk -F '~' -v requests="$statscountryrequests" '
		BEGIN {
			while ((getline ip < requests) > 0) wanted[ip] = 1
			close(requests)
		}
		($1 in wanted) && !seen[$1]++ { print $1 "~" $2 }
	' "$statsgeotmp" > "$statscountryoutput" || statsgeostatus="1"
	# Provider failures retain stale codes. Local parsing and write failures must
	# preserve both the previous GeoIP cache and the installed chart payload.
	if [ "$statsgeostatus" = "0" ]; then
		mv -f "$statsgeotmp" "$statsgeocache" || statsgeostatus="1"
	fi
	rm -f "$statsgeotmp" "$statsgeowork" "$statsgeomissing" "$statsgeobatches" "$statsgeonew" "$statsgeoresponse"
	return "$statsgeostatus"
}

Lookup_Stats_Country() {
	statslookupip="$1"
	statslookupcountry=""
	Is_Enabled "$lookupcountry" || return 0
	if [ -n "$statscountrycache" ] && [ -f "$statscountrycache" ]; then
		statslookupcountry="$(awk -F '~' -v ip="$statslookupip" '$1 == ip {print $2; exit}' "$statscountrycache")"
	fi
	if [ -z "$statslookupcountry" ] && [ "$statscountrybatch" != "1" ]; then
		statslookupcountry="$(Curl_Lookup "https://api.db-ip.com/v2/free/${statslookupip}/countryCode/" 2>/dev/null | grep -E '^[A-Z]{2}$' || echo '**')"
		[ -n "$statscountrycache" ] && printf '%s~%s\n' "$statslookupip" "$statslookupcountry" >> "$statscountrycache"
	fi
	[ -n "$statslookupcountry" ] || statslookupcountry="**"
	printf '%s\n' "$statslookupcountry"
}

Build_Stats_Domain_Cache() {
	# dnsmasq history can exceed hundreds of megabytes. Load the small chart IP
	# request set first, then retain only matching domain replies in one pass.
	statsdomainrequests="$1"
	statsdomainoutput="$2"
	shift 2
	true > "$statsdomainoutput" || return 1
	[ -s "$statsdomainrequests" ] || return 0
	if ! Is_Enabled "$extendedstats"; then
		return 0
	fi
	if [ "$#" -eq "0" ]; then
		[ -f "/opt/var/log/dnsmasq.log" ] || return 0
		set -- /opt/var/log/dnsmasq*
	fi

	awk -v requests="$statsdomainrequests" '
		BEGIN {
			while ((getline ip < requests) > 0) {
				if (ip != "") wanted[ip] = 1
			}
			close(requests)
		}
		/reply.* is ([0-9]{1,3}\.){3}[0-9]{1,3}$/ {
			ip = $NF
			if (!(ip in wanted)) next
			domain = $(NF-2)
			sub(/^http[s]*:\/\//, "", domain)
			sub(/\/.*/, "", domain)
			sub(/^www\./, "", domain)
			key = ip SUBSEP domain
			if (domain != "" && !seen[key]++) {
				if (domains[ip] == "") domains[ip] = domain
				else domains[ip] = domains[ip] " " domain
			}
		}
		END {
			for (ip in domains) print ip "~" domains[ip]
		}
	' "$@" 2>/dev/null > "$statsdomainoutput"
}

Write_Recent_IP_Stats() {
	statsrecentfile="$1"
	# The enrichment maps are already generated in bulk. Join them in one AWK
	# process instead of rescanning three files for every displayed address.
	awk -v reasons="$statsreasoncache" -v countries="$statscountrycache" -v domains="$statsdomaincache" '
		BEGIN {
			while ((readstatus = (getline line < reasons)) > 0) { split(line, field, "~"); reason[field[1]] = field[2] }
			if (readstatus < 0) exit 1
			close(reasons)
			while ((readstatus = (getline line < countries)) > 0) { split(line, field, "~"); country[field[1]] = field[2] }
			if (readstatus < 0) exit 1
			close(countries)
			while ((readstatus = (getline line < domains)) > 0) { split(line, field, "~"); domain[field[1]] = field[2] }
			if (readstatus < 0) exit 1
			close(domains)
		}
		NF {
			ip = $1
			banreason = (reason[ip] == "" ? "No Longer Blacklisted" : substr(reason[ip], 1, 45))
			countrycode = (country[ip] == "" ? "**" : country[ip])
			domainlist = (domain[ip] == "" ? "*" : domain[ip])
			print ip "~" banreason "~https://otx.alienvault.com/indicator/ip/" ip "~" countrycode "~" domainlist
		}
	' > "$statsrecentfile"
}

Write_Top_IP_Stats() {
	statstopfile="$1"
	statstopdomains="$3"
	awk -v countries="$statscountrycache" -v domains="$statsdomaincache" -v includedomains="$statstopdomains" '
		BEGIN {
			while ((readstatus = (getline line < countries)) > 0) { split(line, field, "~"); country[field[1]] = field[2] }
			if (readstatus < 0) exit 1
			close(countries)
			while ((readstatus = (getline line < domains)) > 0) { split(line, field, "~"); domain[field[1]] = field[2] }
			if (readstatus < 0) exit 1
			close(domains)
		}
		NF >= 2 {
			hits = $1
			ip = $2
			countrycode = (country[ip] == "" ? "**" : country[ip])
			if (includedomains == "domains") {
				domainlist = (domain[ip] == "" ? "*" : domain[ip])
				print hits "~" ip "~" countrycode "~" domainlist
			} else print hits "~" ip "~" countrycode
		}
	' > "$statstopfile"
}

Print_Stats_Rows() {
	statsrowfile="$1"
	statsrowmode="$2"
	awk -v mode="$statsrowmode" -v reasons="$statsreasoncache" -v countries="$statscountrycache" -v domains="$statsdomaincache" '
		BEGIN {
			while ((getline line < reasons) > 0) { position = index(line, "~"); reason[substr(line, 1, position - 1)] = substr(line, position + 1) }
			close(reasons)
			while ((getline line < countries) > 0) { position = index(line, "~"); country[substr(line, 1, position - 1)] = substr(line, position + 1) }
			close(countries)
			while ((getline line < domains) > 0) { position = index(line, "~"); domain[substr(line, 1, position - 1)] = substr(line, position + 1) }
			close(domains)
		}
		NF {
			if (mode == 2) { hits = $1; ip = $NF } else { hits = ""; ip = $1 }
			countrycode = (country[ip] == "" ? "**" : country[ip])
			banreason = (reason[ip] == "" ? "No Longer Blacklisted" : reason[ip])
			if (length(banreason) > 45) banreason = substr(banreason, 1, 45)
			domainlist = domain[ip]
			if (hits != "")
				printf "%-10s | %-15s %-4s | %-55s | %-45s | %-60s\n", hits "x", ip, countrycode, "https://otx.alienvault.com/indicator/ip/" ip, banreason, domainlist
			else
				printf "%-15s %-4s | %-55s | %-45s | %-60s \n", ip, countrycode, "https://otx.alienvault.com/indicator/ip/" ip, banreason, domainlist
		}
	' "$statsrowfile"
}

Show_Stats_Block() {
	# Arguments:
	# $1 = source         ("log" selects the prepared history indexes)
	# $2 = pattern        (e.g. "IOT.*$proto")
	# $3 = field          ("SRC", "DST", or "" for full line)
	# $4 = title          (display title)
	# $5 = method         ("head" or "tail")
	# $6 = count          (number of entries)
	# $7 = header_id      (passed to Display_Header)
	# $8 = stats_mode     (1 for recent values, 2 for hit counts)
	[ "$1" = "log" ] && [ -n "$statsindexpath" ] || return 1
	statssource=""

	statspattern="$2"
	statsfield="$3"
	statstitle="$4"
	statsmethod="$5"
	statscount="$6"
	statsheader="${7:-1}"
	statsmode="${8:-1}"
	statsindexedsource=""
	if [ "$1" = "log" ] && [ -n "$statsindexpath" ]; then
		case "${statspattern}:${statsfield}" in
			INBOUND*:SRC) statsindexedsource="${statsindexpath}/inbound-src.txt" ;;
			OUTBOUND*DPT=80*:DST) statsindexedsource="${statsindexpath}/outbound-http-dst.txt" ;;
			OUTBOUND*:DST) statsindexedsource="${statsindexpath}/outbound-all-dst.txt" ;;
			INVALID*:SRC) statsindexedsource="${statsindexpath}/invalid-src.txt" ;;
			FIREWALL*:SRC) statsindexedsource="${statsindexpath}/firewall-src.txt" ;;
			IOT*:DST) statsindexedsource="${statsindexpath}/iot-dst.txt" ;;
		esac
		if [ -n "$statsindexedsource" ]; then
			statssource="$statsindexedsource"
			statspattern=".*"
			statsfield=""
		fi
	fi

	[ -n "$statssource" ] || return 1

	Display_Header "9"
	Red "$statstitle"
	Display_Header "$statsheader"

	if [ "$statsmode" -eq 2 ]; then
		statsextractmode="top"
	elif [ "$statsmethod" = "tail" ]; then
		statsextractmode="oldest"
	else
		statsextractmode="recent"
	fi
	statsblockrows="$TMP_DIR/stats-block-rows.$$"
	Extract_Stats_Values "$statssource" "$statspattern" "" "$statsfield" "$statsextractmode" "$statscount" > "$statsblockrows" \
		|| { rm -f "$statsblockrows"; return 1; }
	Print_Stats_Rows "$statsblockrows" "$statsmode"
	statsblockstatus="$?"
	rm -f "$statsblockrows"
	return "$statsblockstatus"
}

Format_Action_Times() {
	# Format journal display text without rewriting stored records or launching
	# date for every row. Journal timestamps already contain router-local time.
	awk '
		function clock12(value, hour) {
			hour = substr(value, 1, 2) + 0
			return sprintf("%02d%s %s", hour % 12 ? hour % 12 : 12, substr(value, 3, 6), hour < 12 ? "AM" : "PM")
		}
		{
			# ISO journal timestamps include a numeric timezone suffix.
			if (match($0, /[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [+-][0-9][0-9][0-9][0-9]/)) {
				stamp = substr($0, RSTART, RLENGTH)
				$0 = substr($0, 1, RSTART - 1) substr(stamp, 9, 2) "/" substr(stamp, 6, 2) "/" substr(stamp, 1, 4) " " clock12(substr(stamp, 12, 8)) substr($0, RSTART + RLENGTH)
			}
			print
		}'
}

Show_Action_Rule_History() {
	actionhistorycount="$1"
	actionhistorytmp="$TMP_DIR/action-history.$$"
	awk -F '\t' '$1 == "A1" && NF == 12 && $6 == "rules" && $7 == "add" && $8 == "ban" {
		print
	}' "$skynetevents" | tail -n "$actionhistorycount" > "$actionhistorytmp"
	Display_Header "9"
	Red "Last $actionhistorycount Manual Ban Actions"
	Format_Action_Times < "$actionhistorytmp" | awk -F '\t' '
		BEGIN { width = length("| Banned Entries |") }
		{
			kind = ($9 == "address" || $9 == "domain" ? "" : toupper($9) ": ")
			times[NR] = $3
			entries[NR] = kind $10
			if (length(entries[NR]) > width) width = length(entries[NR])
			detail = $11
			sub(/^Comments stored per rule(;[[:space:]]*|$)/, "", detail)
			if ($5 != "success") detail = "[" toupper($5) "]" (detail == "" ? "" : " " detail)
			details[NR] = (detail == "" ? "-" : detail)
		}
		END {
			rowformat = "%-22s | %-" width "s | %s\n"
			printf "\n\n"
			printf rowformat, "--------", "------------------", "-----------"
			printf rowformat, "| Time |", "| Banned Entries |", "| Details |"
			printf rowformat, "--------", "------------------", "-----------"
			printf "\n"
			for (i = 1; i <= NR; i++) printf rowformat, times[i], entries[i], details[i]
		}'
	rm -f "$actionhistorytmp"
}

Print_Action_Records() {
	# Present the structured journal consistently without exposing its storage
	# format. An optional address limits results to actions containing that value.
	actionfilteraddress="$1"
	awk -F '\t' -v address="$actionfilteraddress" '
		$1 == "A1" && NF == 12 {
			if (address != "" && !index(" " $10 " ", " " address " ")) next
			detail = $11 == "" ? "" : " (" $11 ")"
			printf "%s [%s] %-8s %-10s %-8s %-18s - %s%s\n", \
				$3, $4, toupper($5), $6, $7, $8 "/" $9, $10, detail
		}
	' "$skynetevents" | Format_Action_Times
}

Show_Associated_Domains() {
	if Is_Enabled "$extendedstats"; then
		# $1 = IP to search
		loghits="$(grep -E "reply.* is $1" /opt/var/log/dnsmasq* 2>/dev/null)"
		if [ -n "$loghits" ]; then
			Red "Associated Domain(s);"
			assdomains="$(printf '%s\n' "$loghits" | awk '{print $(NF-2)}' | Strip_Domain | Filter_OutIP | sort -u)"
			diversion_lists="$(cat /opt/share/diversion/list/blockinglist /opt/share/diversion/list/blacklist 2>/dev/null)"
			printf '%s\n' "$assdomains" | while IFS= read -r domain; do
				if printf '%s\n' "$diversion_lists" | grep -qE " (www\.)?${domain}$| (www\.)?${domain} "; then
					echo "$domain (Flagged By Diversion)"
				else
					echo "$domain"
				fi
			done
			echo;echo
		fi
	fi
}

Is_Enabled() {
	# $1 = variable value
	[ "$1" = "enabled" ]
}

Search_Ban_Reasons() {
	# One case-insensitive fixed-substring scan covers both live blacklist sets.
	# Malware URLs use persisted cache bindings and managed source names without
	# DNS, country or external lookups.
	bansearchterm="$1"
	bansearchlimit="${2:-25}"
	bansearchdata="$TMP_DIR/ban-reasons.$$"
	bansearchcount="$TMP_DIR/ban-reasons-count.$$"
	bansearchsources="$TMP_DIR/ban-sources.$$"

	[ -n "$bansearchterm" ] || { echo "[*] Ban Reason Can't Be Empty"; return 2; }
	case "$bansearchlimit" in
		""|*[!0-9]*) echo "[*] Result Count Must Be Numeric"; return 2 ;;
	esac
	if [ "$bansearchlimit" -lt "1" ] || [ "$bansearchlimit" -gt "100" ]; then
		echo "[*] Result Count Must Be Between 1 And 100"
		return 2
	fi
	{ ipset save Skynet-Blacklist 2>/dev/null \
		&& ipset save Skynet-BlockedRanges 2>/dev/null; } > "$bansearchdata" || return 1
	if ! Read_Managed_Feed_Selection "$bansearchsources"; then
		: > "$bansearchsources" || { rm -f "$bansearchdata" "$bansearchsources"; return 1; }
	fi

	printf '%-20s | %-7s | %-48s | %s\n' "IP Address / Range" "Type" "Ban Reason" "Source"
	printf '%-20s-+-%-7s-+-%-48s-+-%s\n' "--------------------" "-------" "------------------------------------------------" "------"
	if ! awk -v term="$bansearchterm" -v limit="$bansearchlimit" -v countfile="$bansearchcount" \
		-v bindings="$skynetloc/lists/.manifest" '
		BEGIN {
			while ((getline line < bindings) > 0) {
				if (split(line, binding, " ") == 2 && binding[1] ~ /^https?:\/\// \
					&& binding[2] ~ /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/)
					sources[tolower(binding[2])] = binding[1]
			}
			close(bindings)
		}
		FILENAME == ARGV[1] {
			if (NF == 3 && !(tolower($1) in sources)) sources[tolower($1)] = $2
			next
		}
		$1 == "add" && ($2 == "Skynet-Blacklist" || $2 == "Skynet-BlockedRanges") {
			position = index($0, "comment \"")
			if (!position) next
			reason = substr($0, position + 9)
			sub(/\"$/, "", reason)
			if (index(tolower(reason), tolower(term)) == 0) next
			total++
			if (shown >= limit) next
			type = $2 == "Skynet-Blacklist" ? "IP" : "Range"
			source = "-"
			if (reason ~ /^BanMalware: /) {
				name = reason
				sub(/^BanMalware: /, "", name)
				if (tolower(name) in sources) source = sources[tolower(name)]
			}
			printf "%-20s | %-7s | %-48s | %s\n", $3, type, reason, source
			shown++
		}
		END { print total + 0 > countfile }
	' "$bansearchsources" "$bansearchdata"; then
		rm -f "$bansearchdata" "$bansearchcount" "$bansearchsources"
		return 1
	fi
	bansearchtotal="$(cat "$bansearchcount" 2>/dev/null)"
	rm -f "$bansearchdata" "$bansearchcount" "$bansearchsources"
	echo
	echo "[i] ${bansearchtotal:-0} Matching Ban Entries"
	[ "${bansearchtotal:-0}" -le "$bansearchlimit" ] || echo "[i] Showing First $bansearchlimit Results"
}

Prepare_CLI_Stats_Data() {
	# Build one protocol-aware log index, then batch the enrichment needed by all
	# CLI tables. This replaces repeated full log, IPSet and dnsmasq scans.
	statscliproto="$1"
	statsclilimit="$2"
	statsindexpath="$TMP_DIR/stats-index"
	statslookupips="$TMP_DIR/stats-lookup-ips.txt"
	statsreasoncache="$TMP_DIR/stats-reasons.txt"
	statscountrycache="$TMP_DIR/stats-countries.txt"
	statsdomaincache="$TMP_DIR/stats-domains.txt"
	mkdir -p "$statsindexpath" || return 1
	Build_Stats_Log_Index "$skynetlog" "$statsindexpath" "$statscliproto" || return 1
	true > "$statscountrycache" || return 1

	{
		Extract_Stats_Values "${statsindexpath}/inbound-src.txt" ".*" "" "" "recent" "$statsclilimit"
		Extract_Stats_Values "${statsindexpath}/outbound-all-dst.txt" ".*" "" "" "recent" "$statsclilimit"
		Extract_Stats_Values "${statsindexpath}/invalid-src.txt" ".*" "" "" "recent" "$statsclilimit"
		Extract_Stats_Values "${statsindexpath}/firewall-src.txt" ".*" "" "" "recent" "$statsclilimit"
		Extract_Stats_Values "${statsindexpath}/outbound-http-dst.txt" ".*" "" "" "recent" "$statsclilimit"
		awk -F '\t' '$1 == "R2" && $3 == "ban" && ($4 == "ip" || $4 == "range") && $7 == "enabled" {print $5}' "$skynetrules" | tail -"$statsclilimit"
		Extract_Stats_Values "${statsindexpath}/inbound-src.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
		Extract_Stats_Values "${statsindexpath}/outbound-all-dst.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
		Extract_Stats_Values "${statsindexpath}/invalid-src.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
		Extract_Stats_Values "${statsindexpath}/firewall-src.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
		Extract_Stats_Values "${statsindexpath}/outbound-http-dst.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
		Extract_Stats_Values "${statsindexpath}/iot-dst.txt" ".*" "" "" "top" "$statsclilimit" | awk 'NF >= 2 {print $NF}'
	} | awk 'NF && !seen[$0]++' > "$statslookupips" || return 1
	Build_Stats_Ban_Reason_Cache "$statslookupips" "$skynetipset" "$statsreasoncache" || return 1
	Build_Stats_Domain_Cache "$statslookupips" "$statsdomaincache"
}

History_Stats_Search() {
	# Fixed query templates return aggregates plus the first and requested recent
	# events. Packet history is never reconstructed wholesale for a CLI search.
	historysearchnumber="$(printf '%s\n' "$statssearchvalue" | awk -F '.' 'NF==4 {printf "%.0f", (($1*256+$2)*256+$3)*256+$4}')"
	case "$statssearchmode" in
		ip) printf '%s\n' "$statssearchvalue" | Is_IP || return 2; historysearchwhere="(src=$historysearchnumber OR dst=$historysearchnumber)" ;;
		device) printf '%s\n' "$statssearchvalue" | Is_IP || return 2; historysearchwhere="kind=2 AND src=$historysearchnumber" ;;
		port) printf '%s\n' "$statssearchvalue" | Is_Port || return 2; historysearchwhere="(sport=$statssearchvalue OR dport=$statssearchvalue)" ;;
		invalid) historysearchwhere="kind=3" ;;
		iot) historysearchwhere="kind=4" ;;
		firewall) historysearchwhere="kind=5" ;;
		*) return 2 ;;
	esac
	case "$statssearchproto" in
		"") ;;
		TCP) historysearchwhere="$historysearchwhere AND proto=6" ;;
		UDP) historysearchwhere="$historysearchwhere AND proto=17" ;;
		ICMP) historysearchwhere="$historysearchwhere AND proto=1" ;;
		*) return 2 ;;
	esac
	historysearchlimit="${counter:-10}"
	case "$historysearchlimit" in ""|*[!0-9]*) return 2 ;; esac
	Build_History_Search_Query
	History_Read "BEGIN; $historysearchquery COMMIT;" > "$TMP_DIR/history-search.$$" || return 1
	Render_History_Search_Rows "$statssearchprefix" "$statssearchmode" "$TMP_DIR/history-search.$$" || return 1
	History_Stats_Summary > "$statssearchlogsummary" || return 1
	rm -f "$TMP_DIR/history-search.$$"
}

Build_History_Search_Query() {
	# Callers supply validated numeric predicates. Only port searches display
	# distinct source counts; other modes avoid building an unused distinct set.
	historysearchunique="0"
	[ "$statssearchmode" != "port" ] || historysearchunique="count(DISTINCT src)"
	historysearchquery="
SELECT 'summary',coalesce(strftime('%m %d %H:%M:%S',min(ts),'unixepoch','localtime'),''),coalesce(strftime('%m %d %H:%M:%S',max(ts),'unixepoch','localtime'),''),count(*),$historysearchunique FROM events WHERE $historysearchwhere;
SELECT 'matches',strftime('%m %d %H:%M:%S',ts,'unixepoch','localtime'),kind,src,dst,proto,sport,dport,len,inif,outif,hex(mac),flags,icmp_type,icmp_code FROM events WHERE id IN (SELECT id FROM (SELECT id FROM events WHERE $historysearchwhere ORDER BY id DESC LIMIT $historysearchlimit) UNION SELECT min(id) FROM events WHERE $historysearchwhere) ORDER BY id;"
	if [ "$statssearchmode" = "ip" ]; then
		historysearchquery="$historysearchquery
SELECT 'dpt',count(*),dport FROM events WHERE kind=1 AND src=$historysearchnumber AND dport IS NOT NULL GROUP BY dport;
SELECT 'spt',count(*),sport FROM events WHERE kind=1 AND src=$historysearchnumber AND sport IS NOT NULL GROUP BY sport;"
	elif [ "$statssearchmode" = "device" ]; then
		historysearchquery="$historysearchquery
SELECT CASE WHEN dport IN (80,443) THEN 'http' ELSE 'other' END,count(*),dst FROM events WHERE $historysearchwhere GROUP BY 1,dst;"
	elif [ "$statssearchmode" = "iot" ]; then
		historysearchquery="$historysearchquery SELECT 'other',count(*),dst FROM events WHERE $historysearchwhere GROUP BY dst;"
	fi
}

Render_History_Search_Rows() {
	# Domain batches carry an address marker before each bounded result group.
	# The packet renderer and field order are shared with single-value searches.
	for historysearchfile in matches summary dpt spt http other; do
		case "$2:$historysearchfile" in domain:http|domain:other) continue ;; esac
		true > "$1.$historysearchfile" || return 1
	done
	awk -F '\t' -v path="$1" -v mode="$2" '
		function ip(n) { return int(n/16777216) "." int(n/65536)%256 "." int(n/256)%256 "." n%256 }
		function stamp(s, parts) { if(s=="") return ""; split(s,parts," "); return substr("JanFebMarAprMayJunJulAugSepOctNovDec",(parts[1]-1)*3+1,3) " " (parts[2]+0) " " parts[3] }
		$1=="address" { prefix=$2 "~"; next }
		$1=="summary" { print prefix stamp($2) "~" stamp($3) "~" $4 "~" (mode=="port" ? $5 : 0) > path ".summary" }
		$1=="dpt" || $1=="spt" { print prefix $2 " " $3 > path "." $1 }
		$1=="http" || $1=="other" { print $2 " " ip($3) > path "." $1 }
		$1=="matches" {
			kind=($3==1 ? "INBOUND" : ($3==2 ? "OUTBOUND" : ($3==3 ? "INVALID" : ($3==4 ? "IOT" : "FIREWALL"))))
			protocol=($6==6 ? "TCP" : ($6==17 ? "UDP" : ($6==1 ? "ICMP" : $6)))
			line=stamp($2) " kernel: [BLOCKED - " kind "] IN=" $10 " OUT=" $11
			if($12!="") { mac=""; for(i=1;i<=length($12);i+=2) mac=mac (i==1 ? "" : ":") tolower(substr($12,i,2)); line=line " MAC=" mac }
			line=line " SRC=" ip($4) " DST=" ip($5) " LEN=" $9 " PROTO=" protocol
			if($7!="") line=line " SPT=" $7
			if($8!="") line=line " DPT=" $8
			split("FIN SYN RST PSH ACK URG ECE CWR",names," "); bits=$13+0
			for(i=1;i<=8;i++) { if(bits%2) line=line " " names[i]; bits=int(bits/2) }
			if($14!="") line=line " TYPE=" $14
			if($15!="") line=line " CODE=" $15
			print prefix line > path ".matches"
		}
	' "$3"
}

Build_Stats_Search_Log() {
	# Scan the block log once for a search request. The generated files contain
	# only matching rows and small aggregate tables used by the CLI renderer.
	statssearchmode="$1"
	statssearchvalue="$2"
	statssearchproto="$3"
	statssearchprefix="$4"
	case "$statssearchmode" in
		ip|device) statssearchvalue="$(Normalize_IPSet_Entry ip "$statssearchvalue")" || return 2 ;;
		port)
			printf '%s\n' "$statssearchvalue" | Is_Port || return 2
			statssearchvalue="$(printf '%s\n' "$statssearchvalue" | awk '{print $0+0}')" || return 2
		;;
	esac
	statssearchmatches="${statssearchprefix}.matches"
	statssearchsummary="${statssearchprefix}.summary"
	statssearchdpt="${statssearchprefix}.dpt"
	statssearchspt="${statssearchprefix}.spt"
	statssearchhttp="${statssearchprefix}.http"
	statssearchother="${statssearchprefix}.other"
	statssearchlogsummary="${statssearchprefix}.logsummary"
	rm -f "$statssearchmatches" "$statssearchsummary" "$statssearchdpt" "$statssearchspt" "$statssearchhttp" "$statssearchother" "$statssearchlogsummary"
	History_Ready || return 1
	History_Stats_Search
}

History_Stats_Domain_Search() {
	# Validate the complete resolved list before building SQL. Canonical hosts
	# and their numeric equivalents cannot contain SQL syntax or field separators.
	historydomainaddresses="$(List_To_Lines "$statsdomainvalues" | Normalize_IPSet_Entries ip)" || return 2
	historysearchlimit="${counter:-10}"
	case "$historysearchlimit" in ""|*[!0-9]*) return 2 ;; esac
	historydomainnumbers="$TMP_DIR/history-domain-addresses.$$"
	historydomainquery="$TMP_DIR/history-domain-query.$$"
	historydomainrows="$TMP_DIR/history-domain-rows.$$"
	printf '%s\n' "$historydomainaddresses" | awk -F '.' '!seen[$0]++ {
		printf "%s %.0f\n", $0, (($1*256+$2)*256+$3)*256+$4
	}' > "$historydomainnumbers" || return 1
	statssearchmode="ip"
	# Stream SQL rather than expanding the batch into a command-line argument.
	# Indexed lookups share one snapshot; only first/recent events are returned.
	{
		printf 'BEGIN;\n'
		while read -r historydomainaddress historysearchnumber; do
			historysearchwhere="(src=$historysearchnumber OR dst=$historysearchnumber)"
			Build_History_Search_Query
			printf "SELECT 'address','%s';\n%s\n" "$historydomainaddress" "$historysearchquery"
		done < "$historydomainnumbers"
		printf 'COMMIT;\n'
	} > "$historydomainquery" || return 1
	History_Read < "$historydomainquery" > "$historydomainrows" || return 1
	Render_History_Search_Rows "$statsdomainprefix" domain "$historydomainrows" || return 1
	History_Stats_Summary > "$statsdomainlogsummary" || return 1
	rm -f "$historydomainnumbers" "$historydomainquery" "$historydomainrows"
}

Build_Stats_Domain_Search_Log() {
	# Search every resolved address in one database read transaction.
	statsdomainvalues="$1"
	statsdomainprefix="$2"
	statsdomainmatches="${statsdomainprefix}.matches"
	statsdomainsummary="${statsdomainprefix}.summary"
	statsdomaindpt="${statsdomainprefix}.dpt"
	statsdomainspt="${statsdomainprefix}.spt"
	statsdomainlogsummary="${statsdomainprefix}.logsummary"
	rm -f "$statsdomainmatches" "$statsdomainsummary" "$statsdomaindpt" "$statsdomainspt" "$statsdomainlogsummary"
	History_Ready || return 1
	History_Stats_Domain_Search
}

Remove_Stats_Search_Files() {
	statssearchprefix="$1"
	rm -f "${statssearchprefix}.matches" "${statssearchprefix}.summary" \
		"${statssearchprefix}.dpt" "${statssearchprefix}.spt" \
		"${statssearchprefix}.http" "${statssearchprefix}.other" \
		"${statssearchprefix}.logsummary" "${statssearchprefix}.ips" \
		"${statssearchprefix}.reasons" "${statssearchprefix}.rules"
}

Remove_Stats_Domain_Search_Files() {
	statsdomainprefix="$1"
	rm -f "${statsdomainprefix}.matches" "${statsdomainprefix}.summary" \
		"${statsdomainprefix}.dpt" "${statsdomainprefix}.spt" \
		"${statsdomainprefix}.logsummary" "${statsdomainprefix}.reasons" "${statsdomainprefix}.rules"
}

Print_Stats_Logging_Header() {
	statslogdisplay="${skynetloc}/history.db"
	printf '╔═════════════════════ Logging ═════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Syslog" "$syslogloc"
	Print_Info_Row "Rotated Syslog" "$syslog1loc"
	Print_Info_Row "Skynet Log"       "$statslogdisplay"
	SZ="$(History_Used_Size)" || SZ="Unavailable"
	printf '║ └── %-16s │ %-82s ║\n' "Used/Total" "$SZ / ${logsize}MB"
	if [ -s "$statslogsummary" ]; then
		IFS='~' read -r statseventcount statsuniquecount monitorfirst monitorlast < "$statslogsummary"
		blockedevents="${statseventcount:-0} (${statsuniquecount:-0} Unique IPs)"
		if [ -n "$monitorfirst" ] && [ -n "$monitorlast" ]; then monitorspan="$monitorfirst - $monitorlast"; else monitorspan="No Data"; fi
		Print_Info_Row "Block Events" "$blockedevents"
	else
		Generate_Blocked_Events
	fi
	Print_Info_Row "Manual Bans" "$(awk -F '\t' '$1 == "R2" && $3 == "ban" && $7 == "enabled" {count++} END {print count + 0}' "$skynetrules")"
	Print_Info_Row "Monitor Span" "$monitorspan"
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
}

Set_Stats_Search_Count() {
	case "$1" in
		""|*[!0-9]*) return 2 ;;
	esac
	[ "$1" -ge "1" ] 2>/dev/null || return 2
	counter="$1"
}


History_Stats_Remove() {
	case "$1" in
		ip)
			printf '%s\n' "$2" | Is_IP || return 2
			historyremovenumber="$(printf '%s\n' "$2" | awk -F '.' '{printf "%.0f", (($1*256+$2)*256+$3)*256+$4}')"
			historyremovewhere="src=$historyremovenumber OR dst=$historyremovenumber"
		;;
		port) printf '%s\n' "$2" | Is_Port || return 2; historyremovewhere="sport=$2 OR dport=$2" ;;
		*) return 2 ;;
	esac
	# Subtract only explicitly erased events from retained totals. Time-based
	# pruning intentionally keeps those totals and uses a different operation.
	historyremovelock="${log_lock_held:-0}"
	Acquire_Log_Lock || return 1
	historyremovestatus="0"
	if ! History_Ready; then historyremovestatus="1"
	elif ! logcount="$(History_Write "BEGIN IMMEDIATE;
CREATE TEMP TABLE erased AS SELECT cast(ts/3600 AS INTEGER)*3600 AS hour,kind,count(*) AS hits,sum(coalesce(len,0)) AS bytes FROM events WHERE $historyremovewhere GROUP BY 1,2;
UPDATE hours SET hits=max(0,hits-coalesce((SELECT hits FROM erased WHERE erased.hour=hours.hour AND erased.kind=hours.kind),0)),bytes=max(0,bytes-coalesce((SELECT bytes FROM erased WHERE erased.hour=hours.hour AND erased.kind=hours.kind),0)) WHERE EXISTS (SELECT 1 FROM erased WHERE erased.hour=hours.hour AND erased.kind=hours.kind);
DELETE FROM hours WHERE hits=0;
DELETE FROM events WHERE $historyremovewhere;
SELECT changes();
COMMIT;")"; then historyremovestatus="1"
	fi
	[ "$historyremovelock" = "1" ] || Release_Log_Lock
	return "$historyremovestatus"
}

Stats_Search_IP() {
	case "$#" in 4) ;; 5) Set_Stats_Search_Count "$5" || { echo "[*] Result Count Must Be A Positive Number"; echo; exit 2; } ;; *) echo "[*] Syntax: firewall stats search ip <address> [count]"; echo; exit 2 ;; esac
	if ! echo "$4" | Is_IP; then echo "[*] $4 Is Not A Valid IP"; echo; exit 2; fi
	statssearchaddress="$(Normalize_IPSet_Entry ip "$4")" || return 2
	set -- "$1" "$2" "$3" "$statssearchaddress"
	statssearchprefix="$TMP_DIR/stats-search.$$"
	Build_Stats_Search_Log ip "$4" "" "$statssearchprefix" || exit 1
	statslogsummary="${statssearchprefix}.logsummary"
	Print_Stats_Logging_Header
	printf '%s\n' "$4" > "${statssearchprefix}.ips" || return 1
	Build_Stats_Ban_Reason_Cache "${statssearchprefix}.ips" "$skynetipset" \
		"${statssearchprefix}.reasons" "${statssearchprefix}.rules" || return 1
	Print_Stats_Rule_Explanation "$4" "${statssearchprefix}.rules" || return 1
	echo;echo
	ip="$(echo "$4" | sed 's~\.~\\.~g')"
	Show_Associated_Domains "$ip"
	if Is_Enabled "$lookupcountry"; then
		country="$(Curl_Lookup "https://api.db-ip.com/v2/free/${4}/countryCode/" 2>/dev/null | grep -E '^[A-Z]{2}$' || echo '**')"
		echo "[i] IP Location - $country"
		echo
	fi
	IFS='~' read -r statssearchfirst statssearchlast statssearchtotal statssearchunique < "${statssearchprefix}.summary"
	echo "[i] $4 First Tracked On $statssearchfirst"
	echo "[i] $4 Last Tracked On $statssearchlast"
	echo "[i] $statssearchtotal Blocks Total"
	echo;echo
	Red "Action Log Entries For $4;"
	Print_Action_Records "$4"
	echo;echo
	Red "First Block Tracked From $4;"
	sed -n '1p' "${statssearchprefix}.matches"
	echo;echo
	Red "$counter Most Recent Blocks From $4;"
	tail -"$counter" "${statssearchprefix}.matches"
	echo;echo
	Red "Top $counter Targeted Ports From $4 (Inbound);"
	Display_Header "3"
	sort -nr "${statssearchprefix}.dpt" 2>/dev/null | head -"$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
	echo;echo
	Red "Top $counter Sourced Ports From $4 (Inbound);"
	Display_Header "3"
	sort -nr "${statssearchprefix}.spt" 2>/dev/null | head -"$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
	Remove_Stats_Search_Files "$statssearchprefix"
	echo
}

Stats_Search_Port() {
	case "$#" in 4) ;; 5) Set_Stats_Search_Count "$5" || { echo "[*] Result Count Must Be A Positive Number"; echo; exit 2; } ;; *) echo "[*] Syntax: firewall stats search port <port> [count]"; echo; exit 2 ;; esac
	if ! echo "$4" | Is_Port; then echo "[*] $4 Is Not A Valid Port"; echo; exit 2; fi
	statssearchprefix="$TMP_DIR/stats-search.$$"
	Build_Stats_Search_Log port "$4" "" "$statssearchprefix" || exit 1
	statslogsummary="${statssearchprefix}.logsummary"
	Print_Stats_Logging_Header
	IFS='~' read -r statssearchfirst statssearchlast statssearchtotal statssearchunique < "${statssearchprefix}.summary"
	echo "[i] Port $4 First Tracked On $statssearchfirst"
	echo "[i] Port $4 Last Tracked On $statssearchlast"
	echo "[i] $statssearchtotal Attempts Total"
	echo "[i] $statssearchunique Unique IPs"
	echo;echo
	Red "First Block Tracked On Port $4;"
	sed -n '1p' "${statssearchprefix}.matches"
	echo;echo
	Red "$counter Most Recent Blocks On Port $4;"
	tail -"$counter" "${statssearchprefix}.matches"
	Remove_Stats_Search_Files "$statssearchprefix"
	echo
}

Stats_Search_Device() {
	case "$#" in 4) ;; 5) Set_Stats_Search_Count "$5" || { echo "[*] Result Count Must Be A Positive Number"; echo; exit 2; } ;; *) echo "[*] Syntax: firewall stats search device <address> [count]"; echo; exit 2 ;; esac
	if ! echo "$4" | Is_IP; then echo "[*] $4 Is Not A Valid IP"; echo; exit 2; fi
	statssearchaddress="$(Normalize_IPSet_Entry ip "$4")" || return 2
	set -- "$1" "$2" "$3" "$statssearchaddress"
	statssearchprefix="$TMP_DIR/stats-search.$$"
	Build_Stats_Search_Log device "$4" "$proto" "$statssearchprefix" || exit 1
	statslogsummary="${statssearchprefix}.logsummary"
	Print_Stats_Logging_Header
	IFS='~' read -r statssearchfirst statssearchlast statssearchtotal statssearchunique < "${statssearchprefix}.summary"
	echo "[i] $4 First Tracked On $statssearchfirst"
	echo "[i] $4 Last Tracked On $statssearchlast"
	echo "[i] $statssearchtotal Blocks Total"
	echo;echo
	Red "Device Name;"
	Read_Client_Leases | awk -v ip="$4" '$3 == ip {print $4; found=1; exit} END {if (!found) print "Unknown"}'
	echo;echo
	Red "First Block Tracked From $4;"
	sed -n '1p' "${statssearchprefix}.matches"
	echo;echo
	Red "$counter Most Recent Blocks From $4;"
	tail -"$counter" "${statssearchprefix}.matches"
	{
		awk 'NF >= 2 {print $2}' "${statssearchprefix}.http"
		awk 'NF >= 2 {print $2}' "${statssearchprefix}.other"
	} | awk 'NF && !seen[$0]++' > "$TMP_DIR/stats-lookup-ips.txt"
	statsreasoncache="$TMP_DIR/stats-reasons.txt"
	statscountrycache="$TMP_DIR/stats-countries.txt"
	statsdomaincache="$TMP_DIR/stats-domains.txt"
	statscountrybatch="1"
	Build_Stats_Ban_Reason_Cache "$TMP_DIR/stats-lookup-ips.txt" "$skynetipset" "$statsreasoncache" || exit 1
	Build_Stats_Country_Cache "$TMP_DIR/stats-lookup-ips.txt" "$statscountrycache" || true
	Build_Stats_Domain_Cache "$TMP_DIR/stats-lookup-ips.txt" "$statsdomaincache" || exit 1
	echo;echo
	Red "Top $counter HTTP(s) Blocks (Outbound);"
	Display_Header "2"
	sort -nr "${statssearchprefix}.http" | head -"$counter" > "$TMP_DIR/stats-device-http.$$"
	Print_Stats_Rows "$TMP_DIR/stats-device-http.$$" "2"
	echo;echo
	Red "Top $counter Blocks From (Outbound);"
	Display_Header "2"
	sort -nr "${statssearchprefix}.other" | head -"$counter" > "$TMP_DIR/stats-device-other.$$"
	Print_Stats_Rows "$TMP_DIR/stats-device-other.$$" "2"
	rm -f "$TMP_DIR/stats-device-http.$$" "$TMP_DIR/stats-device-other.$$"
	Remove_Stats_Search_Files "$statssearchprefix"
	unset "statscountrybatch"
}

Stats_Search_Domain() {
	case "$#" in 4) ;; 5) Set_Stats_Search_Count "$5" || { echo "[*] Result Count Must Be A Positive Number"; echo; exit 2; } ;; *) echo "[*] Syntax: firewall stats search domain <domain> [count]"; echo; exit 2 ;; esac
	Require_Connection
	if [ -z "$4" ]; then echo "[*] Domain Field Can't Be Empty - Please Try Again"; echo; exit 2; fi
	domain="$(Normalize_Domain "$4")" || { echo "[*] $4 Is Not A Valid Domain"; echo; exit 2; }
	domainips="$(Resolve_Domain_IP_List "$domain" all)" || { echo "[*] Unable To Resolve $domain"; echo; exit 1; }
	statsdomainprefix="$TMP_DIR/stats-domain-search.$$"
	Build_Stats_Domain_Search_Log "$domainips" "$statsdomainprefix" || exit 1
	statslogsummary="${statsdomainprefix}.logsummary"
	Print_Stats_Logging_Header
	printf '%s\n' "$domainips" | tr ' ' '\n' > "$TMP_DIR/stats-domain-ips.$$" || return 1
	Build_Stats_Ban_Reason_Cache "$TMP_DIR/stats-domain-ips.$$" "$skynetipset" \
		"${statsdomainprefix}.reasons" "${statsdomainprefix}.rules" || return 1
	statscountrycache="$TMP_DIR/stats-domain-countries.$$"
	statscountrybatch="1"
	Build_Stats_Country_Cache "$TMP_DIR/stats-domain-ips.$$" "$statscountrycache" || true
	for ip in $domainips; do
		Print_Stats_Rule_Explanation "$ip" "${statsdomainprefix}.rules" || return 1
		echo
		ip2="$(echo "$ip" | sed 's~\.~\\.~g')"
		Show_Associated_Domains "$ip2"
		echo;echo
		if [ "$statsipbanned" = "1" ]; then
			if Is_Enabled "$lookupcountry"; then
				country="$(Lookup_Stats_Country "$ip" code)"
				echo "[i] IP Location - $country"
				echo
			fi
			statsdomainrow="$(awk -F '~' -v address="$ip" '$1 == address { print $2 "~" $3 "~" $4; exit }' "${statsdomainprefix}.summary")"
			IFS='~' read -r statssearchfirst statssearchlast statssearchtotal <<EOF
$statsdomainrow
EOF
			echo "[i] $ip First Tracked On $statssearchfirst"
			echo "[i] $ip Last Tracked On $statssearchlast"
			echo "[i] $statssearchtotal Blocks Total"
			echo;echo
			Red "Action Log Entries For $ip;"
			Print_Action_Records "$ip"
			echo;echo
			Red "First Block Tracked From $ip;"
			awk -F '~' -v address="$ip" '$1 == address { sub(/^[^~]*~/, ""); print; exit }' "${statsdomainprefix}.matches"
			echo;echo
			Red "$counter Most Recent Blocks From $ip;"
			awk -F '~' -v address="$ip" '$1 == address { sub(/^[^~]*~/, ""); print }' "${statsdomainprefix}.matches" | tail -"$counter"
			echo;echo
			Red "Top $counter Targeted Ports From $ip (Inbound);"
			Display_Header "3"
			awk -F '~' -v address="$ip" '$1 == address { print $2 }' "${statsdomainprefix}.dpt" | sort -nr | head -"$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
			echo;echo
			Red "Top $counter Sourced Ports From $ip (Inbound);"
			Display_Header "3"
			awk -F '~' -v address="$ip" '$1 == address { print $2 }' "${statsdomainprefix}.spt" | sort -nr | head -"$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
			echo
		fi
		echo
		done
	Remove_Stats_Domain_Search_Files "$statsdomainprefix"
	rm -f "$TMP_DIR/stats-domain-ips.$$" "$statscountrycache"
	unset "statscountrybatch"
}

Stats_Search_Connections() {
	if [ -f "/proc/bw_cte_dump" ] && [ -f "/tmp/bwdpi/bwdpi.app.db" ]; then
		Display_Header "11"
		connectionfiltertype="$4"
		connectionfiltervalue="$5"
		# Load the DPI application map once, then decode and filter every
		# connection in the same POSIX AWK process.
		awk -v appdb="/tmp/bwdpi/bwdpi.app.db" -v filtertype="$connectionfiltertype" -v filtervalue="$connectionfiltervalue" '
			function hex_number(value, result, position, digit) {
				value = tolower(value)
				result = 0
				for (position = 1; position <= length(value); position++) {
					digit = index("0123456789abcdef", substr(value, position, 1)) - 1
					if (digit < 0) return 0
					result = (result * 16) + digit
				}
				return result
			}
			BEGIN {
				while ((getline line < appdb) > 0) {
					split(line, field, ",")
					if (field[3] == 0) application[field[1] SUBSEP field[2]] = field[4]
				}
				close(appdb)
			}
			{
				split($0, data, /[[:space:]]+/)
				mark = data[8]; sub(/^mark=/, "", mark); mark = hex_number(mark)
				appid = int(((int(mark / 65536) % 64) * 65536) / 65535)
				categoryid = mark % 65536
				proto = data[2]
				sourceip = data[3]; sub(/^src=/, "", sourceip)
				if (index(sourceip, ":")) sourceip = "IPv6 Address"
				destip = data[4]; sub(/^dst=/, "", destip)
				if (index(destip, ":")) destip = "IPv6 Address"
				sport = data[5]; sub(/^sport=/, "", sport)
				dport = data[6]; sub(/^dport=/, "", dport)
				reason = (appid == 0 && categoryid == 0 ? "Unidentified" : application[appid SUBSEP categoryid])
				if (filtertype == "ip" && filtervalue != "" && filtervalue != sourceip && filtervalue != destip) next
				if (filtertype == "port" && filtervalue != "" && filtervalue != sport && filtervalue != dport) next
				if (filtertype == "proto" && filtervalue != "" && filtervalue != proto) next
				if (filtertype == "id" && filtervalue != "" && filtervalue != reason) next
				printf "%-10s | %-18s | %-10s | %-18s | %-10s | %-18s\n", proto, sourceip, sport, destip, dport, reason
			}
		' /proc/bw_cte_dump
		unset "connectionfiltertype" "connectionfiltervalue"
	else
		echo "Please Enable AiProtection To Use This Feature"
	fi
}

Run_Stats() {
		case "$2" in reset|remove) Purge_Logs || return 1 ;; *) Refresh_History ;; esac
		if ! History_Ready; then
			Log error "Firewall History Is Unavailable - Existing Data Retained"
			return 1
		fi
		nocfg="1"
		if [ "$logmode" = "disabled" ]; then
			echo
			Red "[*] !!! Logging Is Disabled !!!"
			Red "[*] To Enable Use ( sh $0 settings logmode enable )"
			echo
		fi
		case "$2:$3" in
			search:ip|search:port|search:device|search:domain|search:invalid|search:iot|search:firewall) ;;
			reset:*|remove:*|search:*) Print_Stats_Logging_Header ;;
		esac
		counter="10"
		if [ "$2:$3" = "search:firewall" ] || [ "$2:$3" = "search:invalid" ] || [ "$2:$3" = "search:iot" ]; then
			case "$#" in 3) ;; 4) Set_Stats_Search_Count "$4" || return 2 ;; *) return 2 ;; esac
			case "$3" in iot) statscategorylabel="IoT" ;; firewall) statscategorylabel="Firewall" ;; *) statscategorylabel="Invalid" ;; esac
			Build_Stats_Search_Log "$3" "" "" "$TMP_DIR/stats-category.$$" || return 1
			statslogsummary="$TMP_DIR/stats-category.$$.logsummary"
			Print_Stats_Logging_Header
			IFS='~' read -r statssearchfirst statssearchlast statssearchtotal statssearchunique < "$TMP_DIR/stats-category.$$.summary"
			printf '[i] First %s Block Tracked On %s\n[i] Last %s Block Tracked On %s\n[i] %s Blocks Total\n\n' "$statscategorylabel" "$statssearchfirst" "$statscategorylabel" "$statssearchlast" "$statssearchtotal"
			Red "First $statscategorylabel Block Tracked;"
			sed -n '1p' "$TMP_DIR/stats-category.$$.matches"
			echo
			Red "$counter Most Recent $statscategorylabel Blocks;"
			tail -n "$counter" "$TMP_DIR/stats-category.$$.matches"
			if [ "$3" = "iot" ]; then
				echo
				Red "Top $counter IoT Blocks (Outbound);"
				Display_Header "2"
				sort -nr "$TMP_DIR/stats-category.$$.other" > "$TMP_DIR/stats-iot-sorted.$$" \
					&& head -n "$counter" "$TMP_DIR/stats-iot-sorted.$$" > "$TMP_DIR/stats-iot.txt" || return 1
				awk 'NF >= 2 {print $NF}' "$TMP_DIR/stats-iot.txt" > "$TMP_DIR/stats-lookup-ips.txt" || return 1
				statsreasoncache="$TMP_DIR/stats-reasons.txt"
				statscountrycache="$TMP_DIR/stats-countries.txt"
				statsdomaincache="$TMP_DIR/stats-domains.txt"
				true > "$statscountrycache" || return 1
				Build_Stats_Ban_Reason_Cache "$TMP_DIR/stats-lookup-ips.txt" "$skynetipset" "$statsreasoncache" || return 1
				Build_Stats_Domain_Cache "$TMP_DIR/stats-lookup-ips.txt" "$statsdomaincache" || return 1
				Print_Stats_Rows "$TMP_DIR/stats-iot.txt" "2" || return 1
				rm -f "$TMP_DIR/stats-iot-sorted.$$"
			fi
			Remove_Stats_Search_Files "$TMP_DIR/stats-category.$$"
			return 0
		fi
		case "$2" in
			reset)
				Reset_Statistics || exit 1
				echo "[i] Stat Data Reset"
			;;
			remove)
				case "$3" in
					ip)
						if ! echo "$4" | Is_IP; then echo "[*] $4 Is Not A Valid IP"; echo; exit 2; fi
						History_Stats_Remove ip "$4" || exit 1
						echo "[i] $logcount Log Entries Removed Containing IP $4"
					;;
					port)
						if ! echo "$4" | Is_Port; then echo "[*] $4 Is Not A Valid Port"; echo; exit 2; fi
						History_Stats_Remove port "$4" || exit 1
						echo "[i] $logcount Log Entries Removed Containing Port $4"
					;;
					*)
						Command_Not_Recognized
					;;
				esac
			;;
			search)
				case "$3" in
					actions)
						case "$#" in 3) ;; 4) Set_Stats_Search_Count "$4" || { echo "[*] Result Count Must Be A Positive Number"; echo; exit 2; } ;; *) echo "[*] Syntax: firewall stats search actions [count]"; echo; exit 2 ;; esac
						echo "[i] Recorded Actions"
						echo;echo
						Red "$counter Most Recent Actions;"
						Print_Action_Records "" | tail -"$counter"
					;;
					reason)
						case "$#" in 4|5) ;; *) echo "[*] Syntax: firewall stats search reason \"text\" [count]"; echo; exit 2 ;; esac
						Search_Ban_Reasons "$4" "$5" || exit "$?"
					;;
					port)
						Stats_Search_Port "$@" || return "$?"
					;;
					ip)
						Stats_Search_IP "$@" || return "$?"
					;;
					domain)
						Stats_Search_Domain "$@" || return "$?"
					;;
					malware)
						Stats_Search_Malware "$@" || return "$?"
					;;
					manualbans)
						if [ "$4" -eq "$4" ] 2>/dev/null; then counter="$4"; fi
						manualbanfirst="$(awk -F '\t' '$1 == "A1" && $6 == "rules" && $7 == "add" && $8 == "ban" {print $3; exit}' "$skynetevents")"
						manualbanlast="$(awk -F '\t' '$1 == "A1" && $6 == "rules" && $7 == "add" && $8 == "ban" {value = $3} END {print value}' "$skynetevents")"
						echo "First Manual Ban Issued On ${manualbanfirst:-No Data}"
						echo "Last Manual Ban Issued On ${manualbanlast:-No Data}"
						echo;echo
						Red "First Manual Ban Issued;"
						awk -F '\t' '$1 == "A1" && $6 == "rules" && $7 == "add" && $8 == "ban" {print; exit}' "$skynetevents"
						echo;echo
						Red "$counter Most Recent Manual Bans;"
						awk -F '\t' '$1 == "A1" && $6 == "rules" && $7 == "add" && $8 == "ban" {print}' "$skynetevents" | tail -"$counter"
					;;
					device)
						Stats_Search_Device "$@" || return "$?"
					;;
					reports)
						if [ "$4" -eq "$4" ] 2>/dev/null; then counter="$4"; fi
						reportrows="$TMP_DIR/stats-reports.$$"
						grep -F "Skynet: [#] " "$syslog1loc" "$syslogloc" 2>/dev/null > "$reportrows"
						echo "[i] First Report Tracked On $(sed -n '1p' "$reportrows" | awk '{printf "%s %s %s\n", $1, $2, $3}')"
						echo "[i] Last Report Tracked On $(tail -1 "$reportrows" | awk '{printf "%s %s %s\n", $1, $2, $3}')"
						echo;echo
						Red "First Report Tracked;"
						sed -n '1p' "$reportrows"
						echo;echo
						Red "$counter Most Recent Reports;"
						tail -"$counter" "$reportrows"
						rm -f "$reportrows"
					;;
					connections)
						Stats_Search_Connections "$@" || return "$?"
					;;
					*)
						Command_Not_Recognized
					;;
				esac
			;;
			*)
				if [ "$2" -eq "$2" ] 2>/dev/null; then
					counter="$2"
				elif [ "$3" -eq "$3" ] 2>/dev/null; then
					counter="$3"
				fi
				case "$2" in
					tcp)
						proto="TCP"
					;;
					udp)
						proto="UDP"
					;;
					icmp)
						proto="ICMP"
					;;
				esac
				Prepare_CLI_Stats_Data "$proto" "$counter" || {
					echo "[*] Failed To Prepare Statistics Data"
					return 1
				}
				statslogsummary="${statsindexpath}/summary.txt"
				Print_Stats_Logging_Header
				Display_Header "10"
				Red "Top $counter Targeted Ports (Inbound);"
				Display_Header "3"
				Extract_Stats_Values "${statsindexpath}/inbound-dpt.txt" ".*" "" "" "top" "$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
				Display_Header "9"
				Red "Top $counter Attacker Source Ports (Inbound);"
				Display_Header "3"
				Extract_Stats_Values "${statsindexpath}/inbound-spt.txt" ".*" "" "" "top" "$counter" | awk '{printf "%-10s | %-10s | %-60s\n", $1 "x", $2, "https://www.speedguide.net/port.php?port=" $2 }'
				Show_Stats_Block "log" "INBOUND.*$proto" "SRC" "Last $counter Unique Connections Blocked (Inbound)" "head" "$counter" "1" "1"
				Show_Stats_Block "log" "OUTBOUND.*$proto" "DST" "Last $counter Unique Connections Blocked (Outbound)" "head" "$counter" "1" "1"
				if Is_Enabled "$loginvalid"; then
					Show_Stats_Block "log" "INVALID.*$proto" "SRC" "Last $counter Unique Connections Blocked (Invalid)" "head" "$counter" "1" "1"
				fi
				if Is_Enabled "$logfirewall"; then
					Show_Stats_Block "log" "FIREWALL.*$proto" "SRC" "Last $counter Unique Connections Blocked (Firewall)" "head" "$counter" "1" "1"
				fi
				Show_Action_Rule_History "$counter"
				Show_Stats_Block "log" "OUTBOUND.*$proto.*(DPT=80|DPT=443)" "DST" "Last $counter Unique HTTP(s) Blocks (Outbound)" "head" "$counter" "1" "1"
				Show_Stats_Block "log" "OUTBOUND.*$proto.*(DPT=80|DPT=443)" "DST" "Top $counter HTTP(s) Blocks (Outbound)" "head" "$counter" "2" "2"
				Show_Stats_Block "log" "INBOUND.*$proto" "SRC" "Top $counter Blocks (Inbound)" "head" "$counter" "2" "2"
				Show_Stats_Block "log" "OUTBOUND.*$proto" "DST" "Top $counter Blocks (Outbound)" "head" "$counter" "2" "2"
				if Is_Enabled "$loginvalid"; then
					Show_Stats_Block "log" "INVALID.*$proto" "SRC" "Top $counter Blocks (Invalid)" "head" "$counter" "2" "2"
				fi
				if Is_Enabled "$logfirewall"; then
					Show_Stats_Block "log" "FIREWALL.*$proto" "SRC" "Top $counter Blocks (Firewall)" "head" "$counter" "2" "2"
				fi
				if Is_Enabled "$iotblocked"; then
					Show_Stats_Block "log" "IOT.*$proto" "DST" "Top $counter IoT Blocks (Outbound)" "head" "$counter" "2" "2"
				fi
				Display_Header "9"
				Red "Top $counter Blocked Devices (Outbound);"
				Display_Header "4"
				Extract_Stats_Values "${statsindexpath}/outbound-src.txt" ".*" "" "" "top" "$counter" > "$TMP_DIR/statsclients.txt"
				ip neigh > "$TMP_DIR/statsneighbors.txt" 2>/dev/null
				Prepare_Client_Name_Data "$TMP_DIR/statsneighbors.txt" || :
				while read -r hits ipaddr; do
					macaddr="$(awk -v ip="$ipaddr" '$1 == ip { print $5; exit }' "$TMP_DIR/statsneighbors.txt")"
					Resolve_Client_Name
					printf '%-10s | %-16s | %-60s\n' "${hits}x" "${ipaddr}" "$localname"
				done < "$TMP_DIR/statsclients.txt"
				Clear_Client_Name_Data
			;;
		esac
		rm -f "$TMP_DIR/skynetstats.txt"
}

Generate_WebUI_IOT_Data() {
	# Merge three local sources without network lookups: saved blocks, dnsmasq
	# leases and the neighbour table. Prefix records identify their source before
	# awk folds them into one row per IP/CIDR.
	iotinventory="$TMP_DIR/iot-inventory.$$"
	iotrecords="$TMP_DIR/iot-records.$$"
	iotraw="$TMP_DIR/iot-raw.$$"
	# Share the settings snapshot so its saved count and device list agree.
	iotsetsource="${1:-$iotraw}"
	if [ -z "$1" ]; then ipset save Skynet-IOT > "$iotraw" 2>/dev/null || return 1; fi
	awk '$1 == "add" { print "B~" $3 }' "$iotsetsource" > "$iotrecords" || return 1
	# AsusWRT 6 uses separate native leases for guest/SDN dnsmasq instances.
	Read_Client_Leases > "$iotraw" \
		&& awk 'NF >= 4 { print "L~" $3 "~" $2 "~" $4 }' "$iotraw" >> "$iotrecords" || return 1
	# Neighbour discovery is optional enrichment. Discard partial command output
	# on failure; saved devices and lease names remain available without it.
	if ip neigh > "$iotraw" 2>/dev/null; then
		awk '
			/^([0-9]{1,3}\.){3}[0-9]{1,3} / {
				mac = ""; device = ""
				for (i = 1; i <= NF; i++) {
					if ($i == "lladdr") mac = $(i + 1)
					if ($i == "dev") device = $(i + 1)
				}
				# Restrict neighbour discovery to LAN and guest bridges.
				if (device !~ /^br/) next
				print "N~" $1 "~" mac "~" $NF
			}' "$iotraw" >> "$iotrecords" || return 1
	fi

	awk -F '~' '
		$1 == "B" { blocked[$2] = 1; entries[$2] = 1 }
		$1 == "L" {
			entries[$2] = 1
			if (mac[$2] == "") mac[$2] = $3
			lease[$2] = $4
		}
		$1 == "N" {
			entries[$2] = 1
			if ($3 != "") mac[$2] = $3
			state[$2] = tolower($4)
		}
		END {
			for (entry in entries)
				printf "%d~%s~%s~%s~%s\n", blocked[entry] + 0, entry, mac[entry], state[entry], lease[entry]
		}' "$iotrecords" > "$iotinventory" || return 1
	sort -t '~' -k1,1nr -k2,2 "$iotinventory" > "$iotrecords" \
		&& mv -f "$iotrecords" "$iotinventory" || return 1

	printf 'var SkynetIOTDevices = [' >> "$settingstmp" || return 1
	Prepare_Client_Name_Data "$iotinventory" || return 1
	iotfirst="1"
	while IFS='~' read -r iotselected ipaddr macaddr iotstate iotlease; do
		[ -n "$ipaddr" ] || continue
		if [ "${ipaddr#*/}" != "$ipaddr" ] && printf '%s\n' "$ipaddr" | Is_Range; then
			localname="IP Range"
			macaddr="Unknown"
			iotstate="offline"
		else
			Resolve_Client_Name
			if [ "$localname" = "Unknown" ] && [ -n "$iotlease" ] && [ "$iotlease" != "*" ]; then
				localname="$iotlease"
			fi
			if [ "${#macaddr}" -lt 11 ] || [ "${#macaddr}" -gt 17 ] \
				|| ! printf '%s\n' "$macaddr" | Is_MAC; then
				macaddr="Unknown"
				iotstate="offline"
			else
				case "$iotstate" in failed|incomplete|offline|"") iotstate="offline" ;; *) iotstate="online" ;; esac
			fi
		fi
		iotnamejs="$(printf '%s\n' "$localname" | Escape_JS)" || return 1
		if [ "$iotfirst" != "1" ]; then printf ',' >> "$settingstmp" || return 1; fi
		if [ "$iotselected" = "1" ]; then iotselectedjs="true"; else iotselectedjs="false"; fi
		printf '\n\t{ip:\x27%s\x27,mac:\x27%s\x27,name:\x27%s\x27,state:\x27%s\x27,blocked:%s}' \
			"$ipaddr" "$macaddr" "$iotnamejs" "$iotstate" "$iotselectedjs" >> "$settingstmp" || return 1
		iotfirst="0"
	done < "$iotinventory"
	Clear_Client_Name_Data
	printf '\n];\n' >> "$settingstmp" || return 1
	rm -f "$iotinventory" "$iotrecords" "$iotraw"
}

Generate_WebUI_Feed_Data() {
	feedstatusfile="$skynetloc/lists/.sources"
	feedmembership="$skynetloc/lists/.selection"
	if [ ! -e "$feedmembership" ] && [ ! -L "$feedmembership" ]; then feedmembership="/dev/null"; fi
	if [ ! -e "$feedstatusfile" ] && [ ! -L "$feedstatusfile" ]; then feedstatusfile="/dev/null"; fi
	# Membership drives rows; health joins only on the exact name and URL.
	# Missing health is pending, never a fabricated failed download.
	awk -F '\t' -v status="$feedstatusfile" '
		BEGIN {
			quote = sprintf("%c", 39)
			while ((readstatus = getline line < status) > 0) {
				if (split(line, fields, "\t") != 10) continue
				key = fields[1] SUBSEP fields[2]
				state[key] = fields[4]; entries[key] = fields[5]
				checked[key] = fields[6]; success[key] = fields[7]; changed[key] = fields[9]
			}
			close(status)
			if (readstatus < 0) exit 1
			printf "var SkynetFeeds = ["
		}
		function js(value, i, char, output) {
			output = ""
			for (i = 1; i <= length(value); i++) {
				char = substr(value, i, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return quote output quote
		}
		function number(value) { return value ~ /^[0-9]+$/ ? value + 0 : 0 }
		NF >= 3 {
			key = $1 SUBSEP $2
			enabled = $3 == "enabled"
			current = state[key]
			if (!enabled) current = "excluded"
			else if (current == "excluded") current = number(entries[key]) > 0 ? "cached" : "pending"
			else if (current !~ /^(current|cached|failed)$/) current = "pending"
			if (total++) printf ","
			printf "\n\t{name:%s,url:%s,enabled:%s,state:%s,entries:%.0f,checked:%.0f,success:%.0f,changed:%.0f}", \
				js($1), js($2), enabled ? "true" : "false", js(current), number(entries[key]), number(checked[key]), number(success[key]), number(changed[key])
			count[current]++
		}
		END {
			print "\n];"
			printf "var SkynetFeedSummary = {available:%s,total:%d,current:%d,cached:%d,failed:%d,excluded:%d,pending:%d};\n", \
				total ? "true" : "false", total, count["current"], count["cached"], count["failed"], count["excluded"], count["pending"]
		}
	' "$feedmembership" >> "$settingstmp"
}

Generate_WebUI_Country_Data() {
	countrystatusfile="$skynetloc/lists/countries/.manifest"
	if [ ! -e "$countrystatusfile" ] && [ ! -L "$countrystatusfile" ]; then countrystatusfile="/dev/null"; fi
	# Missing source history is optional; an existing unreadable file is an error.
	# One serializer owns the complete array and summary, including escaping.
	awk -F '\t' -v selected="$countrylist" '
		BEGIN {
			quote = sprintf("%c", 39)
			split(selected, values, " "); for (i in values) wanted[values[i]] = 1
			printf "var SkynetCountries = ["
		}
		function js(value, i, char, output) {
			output = ""
			for (i = 1; i <= length(value); i++) {
				char = substr(value, i, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return quote output quote
		}
		function number(value) { return value ~ /^[0-9]+$/ ? value + 0 : 0 }
		$1 ~ /^[a-z][a-z]$/ && ($1 in wanted) && $3 ~ /^(current|cached|failed)$/ {
			if (total++) printf ","
			printf "\n\t{code:%s,url:%s,state:%s,entries:%.0f,checked:%.0f,success:%.0f,changed:%.0f}", \
				js($1), js($2), js($3), number($4), number($5), number($6), number($8)
			count[$3]++
		}
		END {
			print "\n];"
			printf "var SkynetCountrySummary = {available:%s,total:%d,current:%d,cached:%d,failed:%d};\n", \
				total ? "true" : "false", total, count["current"], count["cached"], count["failed"]
		}
	' "$countrystatusfile" >> "$settingstmp"
}

Generate_WebUI_Rule_Data() {
	rulerecords="$TMP_DIR/webui-rules-records.$$"
	rulerecordssorted="${rulerecords}.sorted"
	if [ ! -e "$skynetrules" ] && [ ! -L "$skynetrules" ]; then
		printf 'var SkynetRules = [];\nvar SkynetRuleSummary = {available:false,timeReady:false,now:0,total:0,manualBans:0,manualWhitelists:0,temporary:0,groups:0,groupEntries:0,domains:0,asns:0,current:0,cached:0,pending:0,empty:0,expired:0,failed:0,lastCheck:0};\n' >> "$settingstmp"
		return
	fi
	if Time_Is_Ready; then rulewebnow="$(date +%s)"; rulewebtimeready="true"; else rulewebnow="0"; rulewebtimeready="false"; fi
	rulewebstatusfile="$rulestatusmanifest"
	if [ ! -e "$rulewebstatusfile" ] && [ ! -L "$rulewebstatusfile" ]; then rulewebstatusfile="/dev/null"; fi
	awk -F '\t' -v OFS='\t' -v status="$rulewebstatusfile" -v datadir="$rulesdatadir" -v cachedir="${skynetloc}/lists/rules" -v now="$rulewebnow" '
		BEGIN {
			while ((readstatus = getline line < status) > 0) {
				split(line, field, "\t")
				if (field[1] == "D2") {
					key = field[2] SUBSEP field[3]
					domain_state[key] = field[4]; domain_count[key] = field[5]
					domain_checked[key] = field[6]; domain_success[key] = field[7]
					domain_file[key] = field[11]
				}
			}
			close(status)
			if (readstatus < 0) exit 1
		}
		$1 == "R2" && $7 == "enabled" {
			id = $2; action = $3; type = $4; value = $5; detail = substr($6, 2)
			created = $8 + 0; expires = $9 + 0; data = $10; count = 1
			if (expires > 0 && now > 0 && expires <= now) next
			state = "-"; checked = 0; success = 0; resolved = ""
			if (action == "ban" && (type == "ip" || type == "range")) {
				kind = expires > 0 ? "temporary" : "manual"
				setname = expires > 0 ? "Skynet-TemporaryBans" : "Skynet-UserBans"
				display = detail
			}
			else if (action == "whitelist" && (type == "ip" || type == "range")) { kind = "manual"; setname = "Skynet-UserWhitelist"; display = detail }
			else if (type == "domain") {
				kind = "group"; setname = action == "ban" ? "Skynet-BlacklistDomains" : "Skynet-WhitelistDomains"
				display = value; key = action SUBSEP value
				count = domain_count[key] + 0; state = domain_state[key] == "" ? "pending" : domain_state[key]
				checked = domain_checked[key] + 0; success = domain_success[key] + 0
				# Display only retained cache data, bounded to 64 addresses per rule.
				# Never resolve names during settings generation or accept cache paths.
				if ((state == "current" || state == "cached") && domain_file[key] ~ /^domain\.[0-9a-f]+\.[0-9a-f-]+\.list$/) {
					if (!(key in domain_addresses)) {
						cachefile = cachedir "/" domain_file[key]; addresscount = 0
						while (addresscount < 64 && (getline address < cachefile) > 0) {
							if (address !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) continue
							domain_addresses[key] = domain_addresses[key] (addresscount++ ? " " : "") address
						}
						close(cachefile)
					}
					resolved = domain_addresses[key]
				}
			}
			else if (type == "asn" || type == "import") {
				kind = type == "import" ? "import" : "group"
				setname = action == "ban" ? "Skynet-UserBans" : "Skynet-UserWhitelist"; display = value
				if (expires > 0) setname = "Skynet-TemporaryBans"
				datafile = datadir "/" data
				if (!(data in data_count)) {
					data_count[data] = 0
					while ((datastatus = getline line < datafile) > 0) if (line != "") data_count[data]++
					close(datafile)
					if (datastatus < 0) exit 1
				}
				count = data_count[data]
			}
			else next
			# Prefix empty-capable fields because BusyBox ash collapses adjacent tab
			# delimiters when the generated records are read below.
			print id, kind, action, type, setname, value, "@" detail, "@" display, count, state, checked, success, created, expires, "@" resolved
		}
	' "$skynetrules" > "$rulerecords" || { rm -f "$rulerecords"; return 1; }
	if ! sort -t "$(printf '\t')" -k3,3 -k4,4 -k6,6 "$rulerecords" > "$rulerecordssorted" \
		|| ! mv -f "$rulerecordssorted" "$rulerecords"; then
		rm -f "$rulerecords" "$rulerecordssorted"
		return 1
	fi
	# Sorted logical rows are escaped and summarized together; no per-rule shell
	# subprocesses are needed even for large manual rule registries.
	awk -F '\t' -v ready="$rulewebtimeready" -v now="$rulewebnow" '
		BEGIN { quote = sprintf("%c", 39); printf "var SkynetRules = [" }
		function js(value, i, char, output) {
			output = ""
			for (i = 1; i <= length(value); i++) {
				char = substr(value, i, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return quote output quote
		}
		NF == 15 {
			if (total++) printf ","
			printf "\n\t{id:%s,kind:%s,action:%s,type:%s,target:%s,entry:%s,comment:%s,display:%s,count:%s,state:%s,checked:%s,success:%s,created:%s,expires:%s,resolved:%s}", \
				js($1), js($2), js($3), js($4), js($5), js($6), js(substr($7, 2)), js(substr($8, 2)), $9 + 0, js($10), $11 + 0, $12 + 0, $13 + 0, $14 + 0, js(substr($15, 2))
			if ($4 == "domain") {
				domains++
				if ($10 ~ /^(current|cached|empty|expired|failed)$/) health[$10]++
				else health["pending"]++
				if ($11 > lastcheck) lastcheck = $11
			}
			if ($4 == "asn") asns++
			if ($2 == "manual" && $3 == "ban") bans++
			else if ($2 == "manual" && $3 == "whitelist") whitelists++
			else if ($2 == "temporary" && $3 == "ban") temporary++
			else { groups++; entries += $9 }
		}
		END {
			print "\n];"
			printf "var SkynetRuleSummary = {available:true,timeReady:%s,now:%s,total:%d,manualBans:%d,manualWhitelists:%d,temporary:%d,groups:%d,groupEntries:%d,domains:%d,asns:%d,current:%d,cached:%d,pending:%d,empty:%d,expired:%d,failed:%d,lastCheck:%d};\n", \
				ready, now, total, bans, whitelists, temporary, groups, entries, domains, asns, health["current"], health["cached"], health["pending"], health["empty"], health["expired"], health["failed"], lastcheck
		}
	' "$rulerecords" >> "$settingstmp"
	rulewebstatus="$?"
	rm -f "$rulerecords"
	return "$rulewebstatus"
}

Generate_WebUI_Action_Data() {
	# Keep only the last 200 valid records, including this request's pending
	# actions. Serialization is bounded and does not fork once per field.
	set -- /dev/null
	if [ -e "$skynetevents" ] || [ -L "$skynetevents" ]; then set -- "$@" "$skynetevents"; fi
	if [ -e "$actionqueue" ] || [ -L "$actionqueue" ]; then set -- "$@" "$actionqueue"; fi
	awk -F '\t' '
		BEGIN { quote = sprintf("%c", 39) }
		function js(value, i, char, output) {
			output = ""
			for (i = 1; i <= length(value); i++) {
				char = substr(value, i, 1)
				if (char == "\\") output = output "\\\\"
				else if (char == quote) output = output "\\" quote
				else if (char != "\r") output = output char
			}
			return quote output quote
		}
		$1 == "A1" && NF == 12 && $2 ~ /^[0-9]+$/ &&
		$4 ~ /^(cli|menu|webui|cron|startup)$/ && $5 ~ /^(success|degraded|failed)$/ &&
		$6 ~ /^(rules|iot|countries|feeds|settings|system)$/ { rows[count++ % 200] = $0 }
		END {
			printf "var SkynetActions = ["
			for (i = (count > 200 ? count - 200 : 0); i < count; i++) {
				split(rows[i % 200], field, "\t")
				if (first++) printf ","
				printf "\n\t{epoch:%s,time:%s,origin:%s,result:%s,area:%s,operation:%s,target:%s,type:%s,entries:%s,detail:%s,transaction:%s}", \
					field[2], js(field[3]), js(field[4]), js(field[5]), js(field[6]), js(field[7]), \
					js(field[8]), js(field[9]), js(field[10]), js(field[11]), js(field[12])
			}
			print "\n];"
			printf "var SkynetActionSummary = {total:%d,limit:200};\n", count
		}
	' "$@" >> "$settingstmp"
}

Generate_WebUI_Backup_Data() {
	# The .cab route uses Merlin authentication and its binary-safe file handler.
	# Each immutable point has its own URL; selecting a backup never changes a
	# shared download link belonging to another browser session.
	List_Backup_Points > "$TMP_DIR/backup-points" || return 1
	printf 'var SkynetBackups = [' >> "$settingstmp"
	webuibackupseparator=""
	while IFS= read -r webuibackupid; do
		Resolve_Backup_Point "$webuibackupid" || continue
		webuibackupcreated="$(date -r "$backuplocation" +%s)" || return 1
		# BusyBox ls avoids requiring stat; only the numeric size is read.
		# shellcheck disable=SC2012
		webuibackupsize="$(ls -ln "$backuplocation" | awk '{print $5}')" || return 1
		case "$webuibackupsize" in ""|*[!0-9]*) return 1 ;; esac
		case "$webuibackupid" in latest) webuibackuproute="backup.cab" ;; *) webuibackuproute="backup-$webuibackupid.cab" ;; esac
		# CLI startup and restore also generate metadata with the WebUI unmounted.
		if Is_Enabled "$displaywebui" && [ "$(readlink "/www/user/skynet/$webuibackuproute")" != "$backuplocation" ]; then
			ln -sf "$backuplocation" "/www/user/skynet/$webuibackuproute" || return 1
		fi
		printf '%s{id:"%s",created:%s,size:%s}' "$webuibackupseparator" "$webuibackupid" "$webuibackupcreated" "$webuibackupsize" >> "$settingstmp"
		webuibackupseparator=,
	done < "$TMP_DIR/backup-points"
	printf '];\n' >> "$settingstmp"
}

Build_History_Request() {
	# Only validated numeric values and fixed SQL fragments enter a query.
	historyqueryrange="${1:-today}"
	historyquerykind="${2:-all}"
	historyqueryip="$3"
	historyqueryproto="${4:-all}"
	historyqueryport="$5"
	historyquerycursor="${6:-0}"
	historyquerysnapshot="${7:-0}"
	historyqueryuntil="${9:-0}"
	historyquerylimit="100"
	case "$8" in ""|0) ;; 1) historyquerylimit="1000" ;; *) return 2 ;; esac
	case "$historyqueryrange" in today|7d|90d) ;; *) return 2 ;; esac
	case "$historyquerykind" in all) historykindwhere="" ;; inbound) historykindwhere=" AND kind=1" ;; outbound) historykindwhere=" AND kind=2" ;; invalid) historykindwhere=" AND kind=3" ;; iot) historykindwhere=" AND kind=4" ;; firewall) historykindwhere=" AND kind=5" ;; *) return 2 ;; esac
	case "$historyqueryproto" in all) historyprotowhere="" ;; TCP|tcp) historyprotowhere=" AND proto=6" ;; UDP|udp) historyprotowhere=" AND proto=17" ;; ICMP|icmp) historyprotowhere=" AND proto=1" ;; *) return 2 ;; esac
	for historyquerynumber in "$historyquerycursor" "$historyquerysnapshot" "$historyqueryuntil"; do
		case "$historyquerynumber" in ""|*[!0-9]*) return 2 ;; esac
		[ "${#historyquerynumber}" -le 15 ] || return 2
	done
	# Normalise decimal input before shell arithmetic, which treats leading zeroes as octal.
	historyquerynumbers="$(awk -v cursor="$historyquerycursor" -v snapshot="$historyquerysnapshot" -v until="$historyqueryuntil" 'BEGIN {printf "%.0f %.0f %.0f",cursor,snapshot,until}')" || return 1
	IFS=' ' read -r historyquerycursor historyquerysnapshot historyqueryuntil <<EOF
$historyquerynumbers
EOF
	[ "$historyqueryuntil" -le 253402300799 ] || return 2
	historyipwhere=""
	case "$historyqueryip$historyqueryport" in *[!0-9./]*) return 2 ;; esac
	if [ -n "$historyqueryip" ]; then
		printf '%s\n' "$historyqueryip" | Is_IPRange || return 2
		historyipbounds="$(printf '%s\n' "$historyqueryip" | awk '{split($0,c,"/"); split(c[1],a,"."); n=a[1]*16777216+a[2]*65536+a[3]*256+a[4]; w=2^(32-(c[2]==""?32:c[2])); lo=int(n/w)*w; printf "%.0f %.0f",lo,lo+w-1}')" || return 1
		historyipwhere=" AND (src BETWEEN ${historyipbounds% *} AND ${historyipbounds#* } OR dst BETWEEN ${historyipbounds% *} AND ${historyipbounds#* })"
	fi
	historyportwhere=""
	if [ -n "$historyqueryport" ]; then
		# Packet history includes port zero.
		printf '%s\n' "$historyqueryport" | awk '
			NR == 1 && $0 ~ /^[0-9]{1,5}$/ && $0 >= 0 && $0 <= 65535 { valid = 1 }
			END { exit valid && NR == 1 ? 0 : 1 }
		' || return 2
		historyqueryport="$(printf '%s\n' "$historyqueryport" | awk '{print $0+0}')"
		historyportwhere=" AND (sport=$historyqueryport OR dport=$historyqueryport)"
	fi
	historyquerybounds="$(History_Read "SELECT coalesce((SELECT id FROM events ORDER BY id LIMIT 1),0)||' '||coalesce((SELECT id FROM events ORDER BY id DESC LIMIT 1),0);")" || return 1
	if [ "$historyquerysnapshot" = "0" ]; then historyquerysnapshot="${historyquerybounds#* }"
	elif [ "$historyquerysnapshot" -lt "${historyquerybounds%% *}" ] || [ "$historyquerysnapshot" -gt "${historyquerybounds#* }" ]; then return 3; fi
	[ "$historyquerycursor" -le "$historyquerysnapshot" ] || return 2
	if Time_Is_Ready && [ "$historyqueryuntil" -gt "$(date +%s)" ]; then return 2; fi
	if [ "$historyqueryuntil" = "0" ]; then
		if Time_Is_Ready; then historyqueryuntil="$(date +%s)"
		else historyqueryuntil="$(History_Read "SELECT coalesce((SELECT ts FROM events WHERE id<=$historyquerysnapshot ORDER BY ts DESC LIMIT 1),0);")" || return 1; fi
	fi
	historyquerynow="$historyqueryuntil"
	# The high-water ID excludes newer arrivals while the user pages results.
	case "$historyqueryrange" in
		today)
			historyqueryfrom="$(History_Read "SELECT strftime('%s',$historyqueryuntil,'unixepoch','localtime','start of day','utc');")" || return 1
			case "$historyqueryfrom" in ""|*[!0-9-]*) return 2 ;; esac
		;;
		7d) historyqueryfrom="$((historyquerynow - 604800))" ;;
		90d) historyqueryfrom="$((historyquerynow - 7776000))" ;;
	esac
	historyquerywhere="ts>=$historyqueryfrom AND ts<=$historyqueryuntil AND id<=$historyquerysnapshot$historykindwhere$historyipwhere$historyprotowhere$historyportwhere"
	[ "$historyquerycursor" = "0" ] || historyquerywhere="$historyquerywhere AND id<$historyquerycursor"
	historyqueryrows="$TMP_DIR/history-rows.$$"
	historyquerypoints="$TMP_DIR/history-points.$$"
	History_Read "SELECT id,ts,kind,printf('%d.%d.%d.%d',src>>24,(src>>16)&255,(src>>8)&255,src&255),printf('%d.%d.%d.%d',dst>>24,(dst>>16)&255,(dst>>8)&255,dst&255),proto,coalesce(sport,''),coalesce(dport,''),len,inif,outif,flags,coalesce(icmp_type,''),coalesce(icmp_code,''),hex(mac) FROM events WHERE $historyquerywhere ORDER BY id DESC LIMIT $((historyquerylimit + 1));" > "$historyqueryrows" || return 1
	# Long-term totals deliberately have no address, protocol or port dimension.
	case "$historyqueryrange" in 90d) historyquerybucket="86400" ;; *) historyquerybucket="3600" ;; esac
	if [ "$historyquerycursor" != "0" ] || [ "$historyquerylimit" = "1000" ]; then
		: > "$historyquerypoints"
	else
		History_Read "SELECT (hour/$historyquerybucket)*$historyquerybucket,sum(CASE kind WHEN 1 THEN hits ELSE 0 END),sum(CASE kind WHEN 2 THEN hits ELSE 0 END),sum(CASE kind WHEN 3 THEN hits ELSE 0 END),sum(CASE kind WHEN 4 THEN hits ELSE 0 END),sum(CASE kind WHEN 5 THEN hits ELSE 0 END) FROM hours WHERE hour>=$((historyqueryfrom / 3600 * 3600)) AND hour<=$historyqueryuntil$historykindwhere GROUP BY 1 ORDER BY 1;" > "$historyquerypoints" || return 1
	fi
}

Generate_WebUI_History_Data() {
	if ! History_Ready; then
		printf 'var SkynetHistory = {available:false,rows:[],points:[]};\n' >> "$settingstmp"
		return
	fi
	if ! historywebsummary="$(History_Read "SELECT coalesce((SELECT ts FROM events ORDER BY ts,id LIMIT 1),0),coalesce((SELECT ts FROM events ORDER BY ts DESC,id DESC LIMIT 1),0),coalesce((SELECT value FROM meta WHERE key='collected'),0),coalesce((SELECT value FROM meta WHERE key='limited'),0);")"; then
		printf 'var SkynetHistory = {available:false,error:"History is unavailable",rows:[],points:[]};\n' >> "$settingstmp"
		return
	fi
	historywebrows="/dev/null"
	historywebpoints="/dev/null"
	if [ "$webuihistoryrequest" = "1" ]; then
		historywebrows="$historyqueryrows"
		historywebpoints="$historyquerypoints"
	fi
	awk -F '\t' -v summary="$historywebsummary" -v logging="$logmode" -v rows="$historywebrows" -v points="$historywebpoints" \
		-v limit="${historyquerylimit:-100}" -v snapshot="${historyquerysnapshot:-0}" -v until="${historyqueryuntil:-0}" -v range="${historyqueryrange:-today}" '
		function js(value,i,c,out) {
			out=""; for(i=1;i<=length(value);i++) {c=substr(value,i,1); if(c=="\\" || c=="\"")out=out "\\" c; else if(c=="<")out=out "\\u003c"; else if(c !~ /[[:cntrl:]]/)out=out c}
			return "\"" out "\""
		}
		function nullable(value) {return value==""?"null":value+0}
		function macaddress(value,i,out) {out="";for(i=1;i<=length(value);i+=2)out=out (i==1?"":":") substr(value,i,2);return out}
		function flagtext(value,i,out) {out="";for(i=0;i<8;i++)if(int(value/(2^i))%2)out=out (out==""?"":" ") flag[i];return out}
		BEGIN {
			split(summary,s,"\t"); kind[1]="inbound";kind[2]="outbound";kind[3]="invalid";kind[4]="iot";kind[5]="firewall"
			flag[0]="FIN";flag[1]="SYN";flag[2]="RST";flag[3]="PSH";flag[4]="ACK";flag[5]="URG";flag[6]="ECE";flag[7]="CWR"
			printf "var SkynetHistory = {available:true,logging:%s,earliest:%.0f,latest:%.0f,collected:%.0f,limited:%s,detailDays:7,trendDays:90,range:%s,snapshot:%.0f,rows:[",logging=="enabled"?"true":"false",s[1]+0,s[2]+0,s[3]+0,s[4]+0?"true":"false",js(range),snapshot+0
			while((rowstatus=(getline line < rows))>0) {
				if(++count>limit){more=1;break}
				split(line,f,"\t"); protocol=f[6]==6?"TCP":f[6]==17?"UDP":f[6]==1?"ICMP":f[6]
				printf "%s{id:%.0f,epoch:%.0f,kind:%s,src:%s,dst:%s,protocol:%s,sport:%s,dport:%s,length:%d,inif:%s,outif:%s,flags:%s,icmpType:%s,icmpCode:%s,mac:%s}",(count>1?",":""),f[1],f[2],js(kind[f[3]]),js(f[4]),js(f[5]),js(protocol),nullable(f[7]),nullable(f[8]),f[9],js(f[10]),js(f[11]),js(flagtext(f[12])),nullable(f[13]),nullable(f[14]),js(macaddress(f[15]))
				cursor=f[1]
			}
			close(rows);if(rowstatus<0)exit 1
			printf "],hasMore:%s,nextCursor:%.0f,until:%.0f,points:[",more?"true":"false",cursor+0,until+0
			while((pointstatus=(getline line < points))>0) {split(line,f,"\t");printf "%s[%.0f,%d,%d,%d,%d,%d]",pointcount++?",":"",f[1],f[2],f[3],f[4],f[5],f[6]}
			if(pointstatus<0)exit 1
			close(points);print "]};"
		}
	' >> "$settingstmp"
}

Apply_WebUI_History() {
	settingsresult="error"
	if ! Check_Lock webui history; then settingsresult="busy"; Publish_WebUI_Result; return 1; fi
	historyrequeststale="0"
	# Only refresh collection for the first page. Subsequent pages retain their ID boundary.
	if [ "$(am_settings_get skynet_historysnapshot)" = "0" ] || [ -z "$(am_settings_get skynet_historysnapshot)" ]; then
		Refresh_History
		historyrequeststale="$historyrefreshfailed"
	fi
	if ! History_Ready; then settingsresult="unavailable"; Publish_WebUI_Result; return 1; fi
	Build_History_Request "$(am_settings_get skynet_historyrange)" "$(am_settings_get skynet_historykind)" \
		"$(am_settings_get skynet_historyip)" "$(am_settings_get skynet_historyproto)" "$(am_settings_get skynet_historyport)" \
		"$(am_settings_get skynet_historycursor)" "$(am_settings_get skynet_historysnapshot)" "$(am_settings_get skynet_historyexport)" "$(am_settings_get skynet_historyuntil)"
	case "$?" in 0) settingsresult="success"; webuihistoryrequest="1" ;; 2) settingsresult="validation" ;; 3) settingsresult="stale" ;; *) settingsresult="error" ;; esac
	if [ "$settingsresult" = "success" ] && [ "$historyrequeststale" = "1" ]; then settingsresult="warning:history"; fi
	Publish_WebUI_Result
}

Get_WebUI_Protection_Status() (
	# Check current enforcement with diagnostic variables isolated.
	webuiprotectionnames="$(ipset -n list 2>/dev/null)" || { printf 'unavailable\n'; return 0; }
	webuiprotectionsets="0"
	Check_IPSets || webuiprotectionsets="1"
	webuiprotectionrules="0"
	Check_IPTables || webuiprotectionrules="1"
	case "$fail" in
		*'#iptables-save '*|*'#iptables-check '*) printf 'unavailable\n'; return 0 ;;
	esac
	if [ "$webuiprotectionsets:$webuiprotectionrules" = "0:0" ]; then
		printf 'active\n'
	elif printf '%s\n' "$webuiprotectionnames" | grep -q '^Skynet-'; then
		printf 'partial\n'
	else
		printf 'inactive\n'
	fi
)

Get_WebUI_Block_Counts() (
	# Missing sets count as empty; unreadable sets return unavailable.
	webuicountnames="$(ipset -n list 2>/dev/null)" || return 1
	webuicountips="0"; webuicountranges="0"
	for webuicountset in Skynet-Blacklist Skynet-BlacklistDomains Skynet-BlockedRanges; do
		printf '%s\n' "$webuicountnames" | grep -qxF "$webuicountset" || continue
		webuicount="$(IPSet_Entry_Count "$webuicountset" strict)" || return 1
		case "$webuicountset" in
			Skynet-BlockedRanges) webuicountranges="$webuicount" ;;
			*) webuicountips="$((webuicountips + webuicount))" ;;
		esac
	done
	webuicountfile="$TMP_DIR/webui-counts.$$"
	: > "$webuicountfile" || return 1
	for webuicountset in Skynet-UserBans Skynet-TemporaryBans; do
		printf '%s\n' "$webuicountnames" | grep -qxF "$webuicountset" || continue
		if ! ipset save "$webuicountset" >> "$webuicountfile" 2>/dev/null; then rm -f "$webuicountfile"; return 1; fi
	done
	webuicountuser="$(awk '
		$1 == "add" { if (index($3,"/") && $3 !~ /\/32$/) ranges++; else ips++ }
		END { print ips+0, ranges+0 }
	' "$webuicountfile")" || { rm -f "$webuicountfile"; return 1; }
	rm -f "$webuicountfile"
	printf '%s %s\n' "$((webuicountips + ${webuicountuser%% *}))" "$((webuicountranges + ${webuicountuser#* }))"
)

Generate_WebUI_Settings() {
	# Publish one complete payload. The final generation and request fields let
	# the browser distinguish completed actions from a cached previous response.
	settingsfile="${skynetloc}/webui/settings.js"
	settingstmp="${settingsfile}.tmp.$$"
	settingspreparestatus="0"
	settingsprotectionstatus="$(Get_WebUI_Protection_Status)" || settingsprotectionstatus="unavailable"
	settingscountavailable="true"
	if settingsblockcounts="$(Get_WebUI_Block_Counts)"; then
		blacklist1count="${settingsblockcounts%% *}"; blacklist2count="${settingsblockcounts#* }"
		settingsblacklist1count="$blacklist1count"; settingsblacklist2count="$blacklist2count"
	else
		settingscountavailable="false"; settingsblacklist1count="null"; settingsblacklist2count="null"
	fi
	settingsscripthash="$(SHA256_Hash "$0")" || settingspreparestatus="1"
	customlistjs="$(settings_template="$customlisturl" awk 'BEGIN {
		value = ENVIRON["settings_template"]
		for (i = 1; i <= length(value); i++) {
			char = substr(value, i, 1)
			if (char == "\\" || char == "\"") printf "\\%s", char
			else if (char == "\r" || char == "\n") printf " "
			else printf "%s", char
		}
	}')" || settingspreparestatus="1"
	excludelistsjs="$(printf '%s\n' "$excludelists" | Escape_JS)" || settingspreparestatus="1"
	sysloglocjs="$(printf '%s' "$syslogloc" | Escape_JS)" || settingspreparestatus="1"
	syslog1locjs="$(printf '%s' "$syslog1loc" | Escape_JS)" || settingspreparestatus="1"
	settingsiotraw="$TMP_DIR/settings-iot.$$"
	settingsiotavailable="true"
	if ipset save Skynet-IOT > "$settingsiotraw" 2>/dev/null; then
		settingsiotdata="$(awk '$1 == "add" { if (output != "") output = output " "; output = output $3; count++ } END { print count + 0, output }' "$settingsiotraw")" || settingspreparestatus="1"
		iotcount="${settingsiotdata%% *}"
		iotentries="${settingsiotdata#* }"
	else
		settingsiotavailable="false"; iotcount="null"; iotentries=""
		: > "$settingsiotraw" || settingspreparestatus="1"
	fi
	if [ "$settingspreparestatus" = "0" ] && printf 'var SkynetSettings = {"autoupdate":"%s","banmalwareupdate":"%s","banmalwarelastupdated":"%s","blacklist1count":%s,"blacklist2count":%s,"countrylist":"%s","customlisturl":"%s","excludelists":"%s","filtertraffic":"%s","unbanprivateip":"%s","banaiprotect":"%s","securemode":"%s","loginvalid":"%s","logfirewall":"%s","logsize":"%s","extendedstats":"%s","lookupcountry":"%s","cdnwhitelist":"%s","iotblocked":"%s","iotlogging":"%s","iotports":"%s","iotproto":"%s","iotentries":"%s","iotcount":%s};\n' "$autoupdate" "$banmalwareupdate" "$banmalwarelastupdated" "$settingsblacklist1count" "$settingsblacklist2count" "$countrylist" "$customlistjs" "$excludelistsjs" "$filtertraffic" "$unbanprivateip" "$banaiprotect" "$securemode" "$loginvalid" "$logfirewall" "$logsize" "$extendedstats" "$lookupcountry" "$cdnwhitelist" "$iotblocked" "$iotlogging" "$iotports" "$iotproto" "$iotentries" "$iotcount" > "$settingstmp" \
		&& printf 'SkynetSettings.logmode = "%s";\n' "$logmode" >> "$settingstmp" \
		&& printf 'SkynetSettings.protectionstatus = "%s";\n' "$settingsprotectionstatus" >> "$settingstmp" \
		&& printf 'SkynetSettings.blacklistcountavailable = %s;\nSkynetSettings.iotavailable = %s;\n' "$settingscountavailable" "$settingsiotavailable" >> "$settingstmp" \
		&& printf 'SkynetSettings.version = "%s";\n' "$(Filter_Version < "$0")" >> "$settingstmp" \
		&& printf 'SkynetSettings.scriptsha256 = "%s";\n' "$settingsscripthash" >> "$settingstmp" \
		&& printf 'SkynetSettings.banmalwarehour = "%s";\nSkynetSettings.webuirestart = true;\n' "${banmalwarehour:-auto}" >> "$settingstmp" \
		&& printf 'SkynetSettings.syslogmode = "%s";\n' "$syslogmode" >> "$settingstmp" \
		&& printf "SkynetSettings.syslogloc = '%s';\nSkynetSettings.syslog1loc = '%s';\n" \
			"$sysloglocjs" "$syslog1locjs" >> "$settingstmp" \
		&& Generate_WebUI_IOT_Data "$settingsiotraw" \
		&& Generate_WebUI_Source_Matches \
		&& Generate_WebUI_Feed_Data \
		&& Generate_WebUI_Country_Data \
		&& Generate_WebUI_Rule_Data \
		&& Generate_WebUI_Action_Data \
		&& Generate_WebUI_Backup_Data \
		&& Generate_WebUI_History_Data \
		&& printf 'var SkynetSettingsGenerated = "%s.%s";\n' "$(date +%s)" "$$" >> "$settingstmp" \
		&& printf 'var SkynetSettingsResult = "%s";\n' "${settingsresult:-ready}" >> "$settingstmp" \
		&& printf 'var SkynetSettingsRequest = "%s";\n' "${webuirequestid:-}" >> "$settingstmp" \
		&& [ -s "$settingstmp" ]; then
		# Retain the completed request before replacing shared settings.js.
		Save_WebUI_Terminal_Result "$settingstmp" \
			|| Log error "WebUI Response Retention Failed - Publishing Canonical Response Only"
		if mv -f "$settingstmp" "$settingsfile"; then
			rm -f "$settingsiotraw"
			return 0
		fi
	fi
	rm -f "$settingstmp" "$settingsiotraw"
	Log error "Failed To Generate WebUI Settings - Existing File Retained"
	return 1
}

Generate_Stats() {
	# Generate every chart into an isolated workspace and publish stats.js only
	# after all required arrays are complete. The previous payload survives any
	# parsing, lookup or write failure.
	Addon_API_Supported || return 0
	Is_Enabled "$displaywebui" || return 0
	Is_Enabled "$logmode" || return 0
	if ! History_Ready; then
		Log error "Firewall History Is Unavailable - Existing Statistics Retained"
		return 1
	fi
	Update_Block_Counts strict || { Log error "Failed To Read IPSet Counters - Existing Statistics Retained"; return 1; }

	# Intermediate chart indexes stay in RAM; only the complete payload is
	# published to USB. The process workspace is removed by the cleanup trap.
	statsworkspace="$TMP_DIR/stats"
	if ! mkdir -p "$statsworkspace" || [ ! -w "$statsworkspace" ]; then
		Log error "Failed To Create WebUI Statistics Workspace"
		return 1
	fi

	statsfile="${skynetloc}/webui/stats.js"
	statstmp="${statsfile}.tmp.$$"
	statscountrycache="${statsworkspace}/countries.txt"
	statsdomaincache="${statsworkspace}/domains.txt"
	statsreasoncache="${statsworkspace}/reasons.txt"
	statslookupips="${statsworkspace}/lookup-ips.txt"
	statsruledetails="${statsworkspace}/rule-details.txt"
	statsstatus="0"

	true > "$statstmp" || statsstatus="1"
	true > "$statscountrycache" || statsstatus="1"

	statsprerouting="${statsworkspace}/prerouting.txt"
	statsoutput="${statsworkspace}/output.txt"
	iptables -xnvL PREROUTING -t raw > "$statsprerouting" 2>/dev/null || statsstatus="1"
	iptables -xnvL OUTPUT -t raw > "$statsoutput" 2>/dev/null || statsstatus="1"
	statshits="$(awk '
		index($0, "LOG") == 0 && index($0, "Skynet-Master src") { inbound += $1 }
		index($0, "LOG") == 0 && index($0, "Skynet-Master dst") { outbound += $1 }
		END { print inbound + 0, outbound + 0 }
	' "$statsprerouting" "$statsoutput")" || statsstatus="1"
	statshits="${statshits:-0 0}"
	hits1="${statshits%% *}"
	hits2="${statshits#* }"

	Write_Stats_ToJS "$blacklist1count" "$statstmp" "SetBLCount1" "blcount1" || statsstatus="1"
	Write_Stats_ToJS "$blacklist2count" "$statstmp" "SetBLCount2" "blcount2" || statsstatus="1"
	Write_Stats_ToJS "$hits1" "$statstmp" "SetHits1" "hits1" || statsstatus="1"
	Write_Stats_ToJS "$hits2" "$statstmp" "SetHits2" "hits2" || statsstatus="1"
	statslogsize="$(History_Used_Size)" || statsstatus="1"
	Write_Stats_ToJS "$statslogsize" "$statstmp" "SetStatsSize" "statssize" || statsstatus="1"
	printf 'var SkynetStatsGenerated = "%s.%s";\n' "$(date +%s)" "$$" >> "$statstmp" || statsstatus="1"
	case "${SKYNET_WEBUI_REQUEST:-}" in *[!0-9]*) statsstatus="1" ;; esac
	printf 'var SkynetStatsRequest = "%s";\n' "${SKYNET_WEBUI_REQUEST:-}" >> "$statstmp" || statsstatus="1"

	Build_Stats_Log_Index "$skynetlog" "$statsworkspace" "" webui || statsstatus="1"
	statsspan=""
	IFS= read -r statsspan < "${statsworkspace}/span.txt"
	Write_Stats_ToJS "${statsspan:-N/A}" "$statstmp" "SetStatsDate" "statsdate" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/activity.txt" "$statstmp" "LabelActivityToday" "DataActivityInbound" "DataActivityOutbound" "DataActivityInvalid" "DataActivityIOT" "DataActivityFirewall" || statsstatus="1"
	# Exact collection bounds let the chart identify partial hours without using browser time.
	printf 'var SkynetActivityWindow = {from:%s,until:%s,base:%s};\n' "$statsactivityfrom" "$statsactivityuntil" "$statsactivitybase" >> "$statstmp" || statsstatus="1"

	# Extract chart IPs before enrichment so the large IPSet and dnsmasq histories
	# are each scanned once for only the addresses the WebUI will display.
	Extract_Stats_Values "${statsworkspace}/inbound-src.txt" ".*" "" "" "recent" "10" > "${statsworkspace}/liconn-ips.txt" || statsstatus="1"
	Extract_Stats_Values "${statsworkspace}/outbound-dst.txt" ".*" "" "" "recent" "10" > "${statsworkspace}/loconn-ips.txt" || statsstatus="1"
	Extract_Stats_Values "${statsworkspace}/outbound-http-dst.txt" ".*" "" "" "recent" "10" > "${statsworkspace}/lhconn-ips.txt" || statsstatus="1"
	Extract_Stats_Values "${statsworkspace}/outbound-http-dst.txt" ".*" "" "" "top" "10" > "${statsworkspace}/thconn-ips.txt" || statsstatus="1"
	Extract_Stats_Values "${statsworkspace}/inbound-src.txt" ".*" "" "" "top" "10" > "${statsworkspace}/ticonn-ips.txt" || statsstatus="1"
	Extract_Stats_Values "${statsworkspace}/outbound-dst.txt" ".*" "" "" "top" "10" > "${statsworkspace}/toconn-ips.txt" || statsstatus="1"
	if Is_Enabled "$loginvalid"; then
		Extract_Stats_Values "${statsworkspace}/invalid-src.txt" ".*" "" "" "top" "10" > "${statsworkspace}/tinvconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tinvconn-ips.txt" || statsstatus="1"
	fi

	if Is_Enabled "$logfirewall"; then
		Extract_Stats_Values "${statsworkspace}/firewall-src.txt" ".*" "" "" "top" "10" > "${statsworkspace}/tfwconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tfwconn-ips.txt" || statsstatus="1"
	fi
	if Is_Enabled "$iotblocked"; then
		Extract_Stats_Values "${statsworkspace}/iot-dst.txt" ".*" "" "" "top" "10" > "${statsworkspace}/tiotconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tiotconn-ips.txt" || statsstatus="1"
	fi
	awk 'NF && !seen[$NF]++ {print $NF}' \
		"${statsworkspace}/liconn-ips.txt" "${statsworkspace}/loconn-ips.txt" "${statsworkspace}/lhconn-ips.txt" \
		"${statsworkspace}/thconn-ips.txt" "${statsworkspace}/ticonn-ips.txt" \
		"${statsworkspace}/toconn-ips.txt" "${statsworkspace}/tinvconn-ips.txt" "${statsworkspace}/tiotconn-ips.txt" "${statsworkspace}/tfwconn-ips.txt" \
		> "$statslookupips" || statsstatus="1"
	Build_Stats_Ban_Reason_Cache "$statslookupips" "$skynetipset" "$statsreasoncache" "$statsruledetails" || statsstatus="1"
	statsrulesjs="$(Escape_JS < "$statsruledetails")" || statsstatus="1"
	printf "var SkynetRuleDetails = '%s';\n" "$statsrulesjs" >> "$statstmp" || statsstatus="1"
	unset "statsrulesjs"
	Build_Stats_Domain_Cache "$statslookupips" "$statsdomaincache" || statsstatus="1"
	statscountrybatch="1"
	Build_Stats_Country_Cache "$statslookupips" "$statscountrycache" || statsstatus="1"

	# Inbound Ports
	Extract_Stats_Values "${statsworkspace}/inbound-dpt.txt" ".*" "" "" "top" "10" > "${statsworkspace}/ports.txt" \
		&& awk '{print $1 "~" $2}' "${statsworkspace}/ports.txt" > "${statsworkspace}/iport.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/iport.txt" "$statstmp" "DataInPortHits" "LabelInPortHits" || statsstatus="1"

	# Source Ports
	Extract_Stats_Values "${statsworkspace}/inbound-spt.txt" ".*" "" "" "top" "10" > "${statsworkspace}/ports.txt" \
		&& awk '{print $1 "~" $2}' "${statsworkspace}/ports.txt" > "${statsworkspace}/sport.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/sport.txt" "$statstmp" "DataSPortHits" "LabelSPortHits" || statsstatus="1"

	# Recent Connections
	Write_Recent_IP_Stats "${statsworkspace}/liconn.txt" < "${statsworkspace}/liconn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/liconn.txt" "$statstmp" "LabelInConn_IPs" "LabelInConn_BanReason" "LabelInConn_AlienVault" "LabelInConn_Country" "LabelInConn_AssDomains" || statsstatus="1"

	Write_Recent_IP_Stats "${statsworkspace}/loconn.txt" < "${statsworkspace}/loconn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/loconn.txt" "$statstmp" "LabelOutConn_IPs" "LabelOutConn_BanReason" "LabelOutConn_AlienVault" "LabelOutConn_Country" "LabelOutConn_AssDomains" || statsstatus="1"

	Write_Recent_IP_Stats "${statsworkspace}/lhconn.txt" < "${statsworkspace}/lhconn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/lhconn.txt" "$statstmp" "LabelHTTPConn_IPs" "LabelHTTPConn_BanReason" "LabelHTTPConn_AlienVault" "LabelHTTPConn_Country" "LabelHTTPConn_AssDomains" || statsstatus="1"

	# Top Connections
	Write_Top_IP_Stats "${statsworkspace}/thconn.txt" code domains < "${statsworkspace}/thconn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/thconn.txt" "$statstmp" "DataTHConnHits" "LabelTHConnHits_IPs" "LabelTHConnHits_Country" "LabelTHConnHits_AssDomains" || statsstatus="1"

	Write_Top_IP_Stats "${statsworkspace}/ticonn.txt" code nodomains < "${statsworkspace}/ticonn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/ticonn.txt" "$statstmp" "DataTIConnHits" "LabelTIConnHits_IPs" "LabelTIConnHits_Country" || statsstatus="1"

	Write_Top_IP_Stats "${statsworkspace}/toconn.txt" code domains < "${statsworkspace}/toconn-ips.txt" || statsstatus="1"
	Write_Data_ToJS "${statsworkspace}/toconn.txt" "$statstmp" "DataTOConnHits" "LabelTOConnHits_IPs" "LabelTOConnHits_Country" "LabelTOConnHits_AssDomains" || statsstatus="1"

	if Is_Enabled "$loginvalid"; then
		Write_Top_IP_Stats "${statsworkspace}/tinvconn.txt" code nodomains < "${statsworkspace}/tinvconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tinvconn.txt" || statsstatus="1"
	fi
	Write_Data_ToJS "${statsworkspace}/tinvconn.txt" "$statstmp" "DataTInvConnHits" "LabelTInvConnHits_IPs" "LabelTInvConnHits_Country" || statsstatus="1"

	if Is_Enabled "$logfirewall"; then
		Write_Top_IP_Stats "${statsworkspace}/tfwconn.txt" code nodomains < "${statsworkspace}/tfwconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tfwconn.txt" || statsstatus="1"
	fi
	Write_Data_ToJS "${statsworkspace}/tfwconn.txt" "$statstmp" "DataTFwConnHits" "LabelTFwConnHits_IPs" "LabelTFwConnHits_Country" || statsstatus="1"

	if Is_Enabled "$iotblocked"; then
		Write_Top_IP_Stats "${statsworkspace}/tiotconn.txt" code domains < "${statsworkspace}/tiotconn-ips.txt" || statsstatus="1"
	else
		true > "${statsworkspace}/tiotconn.txt" || statsstatus="1"
	fi
	Write_Data_ToJS "${statsworkspace}/tiotconn.txt" "$statstmp" "DataTIOTConnHits" "LabelTIOTConnHits_IPs" "LabelTIOTConnHits_Country" "LabelTIOTConnHits_AssDomains" || statsstatus="1"

	# Top Clients
	Extract_Stats_Values "${statsworkspace}/outbound-src.txt" ".*" "" "" "top" "10" > "${statsworkspace}/clients.txt" || statsstatus="1"
	statsneighbors="${statsworkspace}/neighbors.txt"
	ip neigh > "$statsneighbors" 2>/dev/null
	Prepare_Client_Name_Data "$statsneighbors" || true
	while read -r statsclienthits statsclientip; do
		[ -n "$statsclientip" ] || continue
		ipaddr="$statsclientip"
		macaddr="$(awk -v ip="$statsclientip" '$1 == ip {print $5; exit}' "$statsneighbors")"
		Resolve_Client_Name
		printf '%s\n' "$macaddr" | Is_MAC || macaddr="Unknown"
		[ "${#localname}" -le 20 ] || localname="$(printf '%s' "$localname" | cut -c1-20)"
		printf '%s~%s (%s)~%s\n' "$statsclienthits" "$statsclientip" "$localname" "$macaddr" || { statsstatus="1"; break; }
	done < "${statsworkspace}/clients.txt" > "${statsworkspace}/tcconn.txt" || statsstatus="1"
	Clear_Client_Name_Data
	Write_Data_ToJS "${statsworkspace}/tcconn.txt" "$statstmp" "DataTCConnHits" "LabelTCConnHits" "LabelTCConnHits_MAC" || statsstatus="1"

	if [ "$statsstatus" = "0" ] && printf 'var SkynetStatsComplete = true;\n' >> "$statstmp" \
		&& [ -s "$statstmp" ]; then
		if [ -n "${SKYNET_WEBUI_REQUEST:-}" ]; then
			Save_WebUI_Stats_Result "$statstmp" "$SKYNET_WEBUI_REQUEST" \
				|| Log error "WebUI Chart Retention Failed - Publishing Canonical Charts Only"
		fi
		if mv -f "$statstmp" "$statsfile"; then
			rm -rf "$statsworkspace"
			Generate_WebUI_Settings
			return "$?"
		fi
	fi

	rm -f "$statstmp"
	rm -rf "$statsworkspace"
	Log error "Failed To Generate WebUI Statistics - Existing File Retained"
	Generate_WebUI_Settings
	return 1
}
Generate_Blocked_Events() {
	blockedevents="Unavailable"; monitorspan="Unavailable"
	if ! History_Ready || ! History_Stats_Summary > "$TMP_DIR/history-summary-display.$$"; then
		rm -f "$TMP_DIR/history-summary-display.$$"
		Print_Info_Row "Block Events" "$blockedevents"
		return 1
	fi
	IFS='~' read -r statseventcount statsuniquecount monitorfirst monitorlast < "$TMP_DIR/history-summary-display.$$"
	blockedevents="$statseventcount ($statsuniquecount Unique IPs)"
	if [ -n "$monitorfirst" ]; then monitorspan="$monitorfirst - $monitorlast"; else monitorspan="No Data"; fi
	rm -f "$TMP_DIR/history-summary-display.$$"
	Print_Info_Row "Block Events" "$blockedevents"
}

########################
#- WebUI Installation -#
########################

Valid_WebUI_Request_ID() {
	case "$1" in ""|*[!0-9]*) return 1 ;; esac
	[ "${#1}" -le 32 ]
}

Prepare_WebUI_Result_Cache() {
	webuiresultdir="/tmp/skynet/webui-results"
	[ ! -L "$webuiresultdir" ] && { [ ! -e "$webuiresultdir" ] || [ -d "$webuiresultdir" ]; } || return 1
	(umask 077; mkdir -p "$webuiresultdir") && chmod 700 "$webuiresultdir" || return 1
	mkdir -p /www/user/skynet || return 1
	if [ "$(readlink /www/user/skynet/results)" != "$webuiresultdir" ]; then
		# Never replace an unmanaged directory with the authenticated cache route.
		[ ! -e /www/user/skynet/results ] || [ -L /www/user/skynet/results ] || return 1
		ln -sfn "$webuiresultdir" /www/user/skynet/results || return 1
	fi
}

Prune_WebUI_Result_Cache() (
	webuiresultprunedir="/tmp/skynet/webui-results"
	[ ! -L "$webuiresultprunedir" ] || return 1
	[ -d "$webuiresultprunedir" ] || return 0
	webuiresultnow="$(date +%s)" || return 1
	case "$webuiresultnow" in ""|*[!0-9]*) return 1 ;; esac
	webuiresultindex="$TMP_DIR/webui-result-index.$$"
	: > "$webuiresultindex" || return 1
	for webuiresultfile in "$webuiresultprunedir/"*.js; do
		[ -f "$webuiresultfile" ] && [ ! -L "$webuiresultfile" ] || continue
		webuiresultid="${webuiresultfile##*/}"
		case "$webuiresultid" in *.stats.js) webuiresultid="${webuiresultid%.stats.js}" ;; *) webuiresultid="${webuiresultid%.js}" ;; esac
		Valid_WebUI_Request_ID "$webuiresultid" || continue
		webuiresultepoch="$(date -r "$webuiresultfile" +%s)" || { rm -f "$webuiresultindex"; return 1; }
		case "$webuiresultepoch" in ""|*[!0-9]*) rm -f "$webuiresultindex"; return 1 ;; esac
		printf '%s %s\n' "$webuiresultepoch" "$webuiresultid" >> "$webuiresultindex" \
			|| { rm -f "$webuiresultindex"; return 1; }
	done
	# Keep the newest twenty requests, counting paired charts only once.
	if ! awk '{if ($1 > latest[$2]) latest[$2]=$1} END {for (id in latest) print latest[id],id}' "$webuiresultindex" > "$webuiresultindex.unique" \
		|| ! sort -k1,1nr -k2,2 "$webuiresultindex.unique" > "$webuiresultindex.sorted"; then
		rm -f "$webuiresultindex" "$webuiresultindex.unique" "$webuiresultindex.sorted"; return 1
	fi
	webuiresultcount="0"
	# Unlinking the sorted input only occurs on immediate return; no read follows.
	# shellcheck disable=SC2094
	while read -r webuiresultepoch webuiresultid; do
		webuiresultcount="$((webuiresultcount + 1))"
		[ "$webuiresultcount" -gt 20 ] || [ "$((webuiresultnow - webuiresultepoch))" -gt 1800 ] || continue
		rm -f "$webuiresultprunedir/$webuiresultid.js" "$webuiresultprunedir/$webuiresultid.stats.js" \
			|| { rm -f "$webuiresultindex" "$webuiresultindex.unique" "$webuiresultindex.sorted"; return 1; }
	done < "$webuiresultindex.sorted"
	rm -f "$webuiresultindex" "$webuiresultindex.unique" "$webuiresultindex.sorted"
)

Save_WebUI_Stats_Result() (
	Valid_WebUI_Request_ID "$2" || return 1
	Prepare_WebUI_Result_Cache || return 1
	webuistatsfile="$webuiresultdir/$2.stats.js"
	if [ -e "$webuistatsfile" ] || [ -L "$webuistatsfile" ]; then
		[ ! -L "$webuistatsfile" ] && [ -f "$webuistatsfile" ] \
			&& grep -qxF "var SkynetStatsRequest = \"$2\";" "$webuistatsfile" \
			&& grep -qxF 'var SkynetStatsComplete = true;' "$webuistatsfile"
		return "$?"
	fi
	webuistatssnapshot="$TMP_DIR/webui-result-stats.$2.$$"
	# Validate the copied inode: canonical stats may be replaced between reads.
	if ! (umask 077; cat "$1" > "$webuistatssnapshot") \
		|| ! grep -qxF "var SkynetStatsRequest = \"$2\";" "$webuistatssnapshot" \
		|| ! grep -qxF 'var SkynetStatsComplete = true;' "$webuistatssnapshot" \
		|| ! chmod 600 "$webuistatssnapshot"; then
		rm -f "$webuistatssnapshot"; return 1
	fi
	# A hard link publishes atomically without replacing a completed same-ID job.
	if ! ln "$webuistatssnapshot" "$webuistatsfile" 2>/dev/null; then
		if [ -L "$webuistatsfile" ] || [ ! -f "$webuistatsfile" ] \
			|| ! grep -qxF "var SkynetStatsRequest = \"$2\";" "$webuistatsfile" \
			|| ! grep -qxF 'var SkynetStatsComplete = true;' "$webuistatsfile"; then
			rm -f "$webuistatssnapshot"; return 1
		fi
	fi
	rm -f "$webuistatssnapshot"
	Prune_WebUI_Result_Cache
)

Save_WebUI_Terminal_Result() (
	[ -n "${webuirequestid:-}" ] || return 0
	case "${settingsresult:-ready}" in ready|"") return 0 ;; esac
	Valid_WebUI_Request_ID "$webuirequestid" || return 1
	Prepare_WebUI_Result_Cache || return 1
	webuiterminalfile="$webuiresultdir/$webuirequestid.js"
	if [ -e "$webuiterminalfile" ] || [ -L "$webuiterminalfile" ]; then
		[ ! -L "$webuiterminalfile" ] && [ -f "$webuiterminalfile" ] \
			&& grep -qxF "var SkynetResponseRequest = \"$webuirequestid\";" "$webuiterminalfile" \
			&& grep -qxF 'var SkynetResponseComplete = true;' "$webuiterminalfile"
		return "$?"
	fi
	webuiterminalsnapshot="$TMP_DIR/webui-result-terminal.$webuirequestid.$$"
	webuiterminalstats="false"
	if ! (umask 077; cat "$1" > "$webuiterminalsnapshot") \
		|| ! grep -qxF "var SkynetSettingsRequest = \"$webuirequestid\";" "$webuiterminalsnapshot"; then
		rm -f "$webuiterminalsnapshot"; return 1
	fi
	case "${webuiaction:-}:$settingsresult" in
		SkynetStats:success|SkynetStats:warning:history|SkynetStatsReset:success|SkynetStatsReset:warning:history)
			Save_WebUI_Stats_Result "${skynetloc}/webui/stats.js" "$webuirequestid" \
				|| { rm -f "$webuiterminalsnapshot"; return 1; }
			if ! cat "$webuiresultdir/$webuirequestid.stats.js" >> "$webuiterminalsnapshot"; then
				rm -f "$webuiterminalsnapshot"; return 1
			fi
			webuiterminalstats="true"
		;;
	esac
	if ! printf '\nvar SkynetResponseRequest = "%s";\nvar SkynetResponseStats = %s;\nvar SkynetResponseComplete = true;\n' \
		"$webuirequestid" "$webuiterminalstats" >> "$webuiterminalsnapshot" \
		|| ! chmod 600 "$webuiterminalsnapshot"; then
		rm -f "$webuiterminalsnapshot"; return 1
	fi
	if ! ln "$webuiterminalsnapshot" "$webuiterminalfile" 2>/dev/null; then
		if [ -L "$webuiterminalfile" ] || [ ! -f "$webuiterminalfile" ] \
			|| ! grep -qxF 'var SkynetResponseComplete = true;' "$webuiterminalfile"; then
			rm -f "$webuiterminalsnapshot"; return 1
		fi
	fi
	rm -f "$webuiterminalsnapshot"
	Prune_WebUI_Result_Cache
)

Check_WebUI_Menu() {
	case "$MyPage" in user[1-9].asp|user1[0-9].asp|user20.asp) ;; *) return 1 ;; esac
	if [ "$(uname -o)" != "ASUSWRT-Merlin" ]; then
		[ "$(cat "/www/user/${MyPage%.asp}.title" 2>/dev/null)" = "Skynet" ]
		return "$?"
	fi
	awk -v page="$MyPage" '
		BEGIN {
			gsub(/[.]/, "[.]", page)
			entry = "[{][ \t]*url[ \t]*:[ \t]*\"" page "\"[ \t]*,[ \t]*tabName[ \t]*:[ \t]*\"Skynet\"[ \t]*[}]"
		}
		{ while (match($0, entry)) { found++; $0 = substr($0, RSTART + RLENGTH) } }
		END { exit (found != 1) }
	' /www/require/modules/menuTree.js
}

Update_WebUI_Menu() {
	case "$1" in install|uninstall) ;; *) return 2 ;; esac
	case "$MyPage" in user[1-9].asp|user1[0-9].asp|user20.asp) ;; *) return 1 ;; esac
	webuimenusource="/www/require/modules/menuTree.js"
	[ ! -f /tmp/menuTree.js ] || webuimenusource="/tmp/menuTree.js"
	webuimenutmp="/tmp/menuTree.js.tmp.$$"
	webuimenubackup="/tmp/menuTree.js.backup.$$"
	# Require one Firewall anchor and preserve other addon menu entries.
	if ! awk -v action="$1" -v page="$MyPage" '
		BEGIN {
			pagepattern = page; gsub(/[.]/, "[.]", pagepattern)
			owned = "[{][ \t]*url[ \t]*:[ \t]*\"" pagepattern "\"[ \t]*,[ \t]*tabName[ \t]*:[ \t]*\"Skynet\"[ \t]*[}][ \t]*,?"
			anchor = "[{][ \t]*url[ \t]*:[ \t]*\"Advanced_Firewall_Content[.]asp\"[ \t]*,[ \t]*tabName[ \t]*:[ \t]*\"[^\"]*\"[ \t]*[}][ \t]*,"
			entry = "{url: \"" page "\", tabName: \"Skynet\"},"
		}
		{
			removed = gsub(owned, "")
			if (removed && $0 ~ /^[ \t]*$/) next
			if (action == "install") {
				remainder = $0
				while (match(remainder, anchor)) { anchors++; remainder = substr(remainder, RSTART + RLENGTH) }
				sub(anchor, "&\n" entry)
			}
			print
		}
		END { if (action == "install" && anchors != 1) exit 1 }
	' "$webuimenusource" > "$webuimenutmp"; then
		rm -f "$webuimenutmp"
		Log error "Unable To Update Skynet Navigation - Menu Unreadable Or Firewall Tab Not Unique"
		return 1
	fi
	if ! cp -f "$webuimenusource" "$webuimenubackup" || ! mv -f "$webuimenutmp" /tmp/menuTree.js; then
		rm -f "$webuimenutmp" "$webuimenubackup"
		Log error "Unable To Publish Skynet Navigation"
		return 1
	fi
	umount /www/require/modules/menuTree.js 2>/dev/null
	if ! mount -o bind /tmp/menuTree.js /www/require/modules/menuTree.js; then
		if mv -f "$webuimenubackup" /tmp/menuTree.js; then
			mount -o bind /tmp/menuTree.js /www/require/modules/menuTree.js \
				|| Log error "Unable To Restore Previous WebUI Menu Mount"
		else
			Log error "Previous WebUI Menu Retained At $webuimenubackup"
		fi
		Log error "Unable To Mount Skynet Navigation"
		return 1
	fi
	rm -f "$webuimenubackup"
}

Find_WebUI_Page() {
	# Prefer an exact source match, then reclaim an older Skynet page by its
	# unique title. This avoids consuming a second Merlin user-page slot.
	# Restoring disabled settings must still find and remove an existing page.
	MyPage="none"
	if Addon_API_Supported; then
		webuipagemd5=""
		[ ! -f "$1" ] || webuipagemd5="$(md5sum < "$1")"
		for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
			page="/www/user/user$i.asp"
			if [ -f "$page" ] && [ "$webuipagemd5" = "$(md5sum < "$page")" ]; then
				MyPage="user$i.asp"
				return
			elif [ -f "$page" ] && grep -qF '<title>Skynet Statistics</title>' "$page"; then
				MyPage="user$i.asp"
				return
			elif [ "$2" != "existing" ] && [ "$MyPage" = "none" ] \
				&& [ ! -e "$page" ] && [ ! -L "$page" ] \
				&& [ ! -e "${page%.asp}.title" ] && [ ! -L "${page%.asp}.title" ]; then
				MyPage="user$i.asp"
			fi
		done
	fi
}

Prepare_Shared_Settings_Export() {
	[ ! -L /www/user/skynet ] && { [ ! -e /www/user/skynet ] || [ -d /www/user/skynet ]; } || return 1
	mkdir -p /www/user/skynet || return 1
	if [ -e /www/user/skynet/shared-settings.cab ] || [ -L /www/user/skynet/shared-settings.cab ]; then
		[ -L /www/user/skynet/shared-settings.cab ] \
			&& [ "$(readlink /www/user/skynet/shared-settings.cab)" = /jffs/addons/custom_settings.txt ] || return 1
	fi
	if [ ! -e /jffs/addons/custom_settings.txt ] && [ ! -L /jffs/addons/custom_settings.txt ]; then
		mkdir -p /jffs/addons || return 1
		(umask 077; set -C; : > /jffs/addons/custom_settings.txt) 2>/dev/null \
			|| { [ -f /jffs/addons/custom_settings.txt ] && [ -r /jffs/addons/custom_settings.txt ] || return 1; }
	fi
	[ -f /jffs/addons/custom_settings.txt ] && [ -r /jffs/addons/custom_settings.txt ] || return 1
	if [ -L /www/user/skynet/shared-settings.cab ] \
		&& [ "$(readlink /www/user/skynet/shared-settings.cab)" = /jffs/addons/custom_settings.txt ]; then
		return 0
	fi
	ln -snT /jffs/addons/custom_settings.txt /www/user/skynet/shared-settings.cab
}

Install_WebUI_Page() {
	Addon_API_Supported || return 1
	Is_Enabled "$displaywebui" || return 0
	[ -f "${skynetloc}/webui/skynet.asp" ] || {
		Log error "Unable To Mount Skynet Web Page - Source File Missing"
		return 1
	}

	Find_WebUI_Page "${skynetloc}/webui/skynet.asp"
	if [ "$MyPage" = "none" ]; then
		Log error "Unable To Mount Skynet Web Page - No Mount Points Available"
		return 1
	fi
	Prepare_Shared_Settings_Export || { Log error "Unable To Mount Shared WebUI Settings"; return 1; }
	Log info "Mounting Skynet Web Page As $MyPage"
	if [ "$(uname -o)" = "ASUSWRT-Merlin" ]; then
		Update_WebUI_Menu install || return 1
	else
		MyPageTitle="${MyPage%.asp}.title"
		echo "Skynet" > "/www/user/$MyPageTitle" || return 1
	fi
	ln -sf "${skynetloc}/webui/skynet.asp" "/www/user/$MyPage" || return 1
	mkdir -p "/www/user/skynet" \
		&& ln -sf "${skynetloc}/webui/stats.js" "/www/user/skynet/stats.js" \
		&& ln -sf "${skynetloc}/webui/settings.js" "/www/user/skynet/settings.js" \
		&& ln -sf "${skynetloc}/Skynet-Backup.tar.gz" /www/user/skynet/backup.cab \
		|| return 1
	Prepare_WebUI_Result_Cache || Log error "Retained WebUI Responses Could Not Be Mounted"
	Unload_Cron "genstats" || return 1
	Load_Cron "genstats"
}

Uninstall_WebUI_Page() {
	Find_WebUI_Page "${skynetloc}/webui/skynet.asp" existing
	if [ -n "$MyPage" ] && [ "$MyPage" != "none" ]; then
		if [ "$(uname -o)" = "ASUSWRT-Merlin" ]; then
			Update_WebUI_Menu uninstall || return 1
		else
			MyPageTitle="${MyPage%.asp}.title"
			rm -f "/www/user/$MyPageTitle" || return 1
		fi
		rm -f "/www/user/$MyPage" && rm -rf "/www/user/skynet" || return 1
	fi
	Unload_Cron "genstats"
}

Download_File() {
	# Download beside the destination and replace only a complete file. The SHA-256
	# comparison avoids unnecessary flash/USB writes when content is unchanged.
	# "stage" retains the validated temporary file for a coordinated update.
	downloadfile="$1"
	downloaddest="$2"
	downloadforce="$3"
	downloadaction="$4"
	downloadchanged="0"

	downloadurl="${remotedir}/${downloadfile}"
	downloadname="$(basename "$downloadfile")"
	downloadtmp="${downloaddest}.tmp.$$"

	if ! Curl_Fetch -o "$downloadtmp" "$downloadurl" || [ ! -s "$downloadtmp" ]; then
		rm -f "$downloadtmp"
		Log error "Failed To Update $downloadname"
		return 1
	fi

	downloadlocalsha256=""
	if ! downloadremotesha256="$(SHA256_Hash "$downloadtmp")" \
		|| { { [ -e "$downloaddest" ] || [ -L "$downloaddest" ]; } \
			&& ! downloadlocalsha256="$(SHA256_Hash "$downloaddest")"; }; then
		rm -f "$downloadtmp"
		Log error "Failed To Hash $downloadname - Existing File Retained"
		return 1
	fi
	if [ "$downloadname" = "firewall.sh" ]; then
		if ! chmod 755 "$downloadtmp" || ! sh -n "$downloadtmp"; then
			rm -f "$downloadtmp"
			Log error "Invalid Update File Detected ($downloadname)"
			return 1
		fi
	fi
	if [ "$downloadname" = "skynet.asp" ] \
		&& { ! grep -qF 'SkynetUI.initialize = function()' "$downloadtmp" \
			|| ! grep -qF '</html>' "$downloadtmp"; }; then
		rm -f "$downloadtmp"
		Log error "Invalid Update File Detected ($downloadname)"
		return 1
	fi
	if [ "$downloadremotesha256" != "$downloadlocalsha256" ] || [ "$downloadforce" = "-f" ]; then
		downloadchanged="1"
	fi

	if [ "$downloadaction" = "stage" ]; then
		return 0
	fi
	if [ "$downloadchanged" = "1" ]; then
		if mv -f "$downloadtmp" "$downloaddest"; then
			echo "[i] Updated $downloadname"
		else
			rm -f "$downloadtmp"
			Log error "Failed To Update $downloadname"
			return 1
		fi
	else
		rm -f "$downloadtmp"
		echo "[i] No change to $downloadname (SHA-256 matched)"
	fi
}

########################
#- Devices And Storage -#
########################

Read_Client_Leases() {
	# Read available primary LAN and guest/SDN DHCP lease files.
	set --
	for clientleasefile in /var/lib/misc/dnsmasq*.leases; do
		[ -e "$clientleasefile" ] || [ -L "$clientleasefile" ] || continue
		set -- "$@" "$clientleasefile"
	done
	[ "$#" -gt 0 ] || return 0
	awk 'NF >= 4 {print}' "$@"
}

Prepare_Client_Name_Data() {
	# Resolve only the OUI prefixes present in the supplied device data. The
	# 1.3MB Merlin database is then scanned once instead of once per device.
	clientouifile="$TMP_DIR/client-ouis.$$"
	clientouiprepared="0"
	rm -f "$clientouifile"
	[ -s "$1" ] && [ -r /www/ajax/ouiDB.json ] || return 0
	if awk '
		NR == FNR {
			record=$0
			gsub(/~/, " ", record)
			count=split(record, field, /[[:space:]]+/)
			for (i=1; i <= count; i++) {
				mac=field[i]
				gsub(/:/, "", mac)
				if (length(mac) == 12 && mac !~ /[^0-9A-Fa-f]/)
					wanted[toupper(substr(mac, 1, 6))]=1
			}
			next
		}
		{
			prefix=toupper(substr($0, 2, 6))
			if (prefix in wanted) {
				vendor=$0
				sub(/^[^:]*:[[:space:]]*"/, "", vendor)
				sub(/",?[[:space:]]*$/, "", vendor)
				print prefix "\t" vendor
			}
		}
	' "$1" /www/ajax/ouiDB.json > "$clientouifile"; then
		clientouiprepared="1"
		return 0
	fi
	rm -f "$clientouifile"
	return 1
}

Clear_Client_Name_Data() {
	rm -f "$clientouifile"
	unset "clientouifile" "clientouiprepared"
}

Resolve_Client_Name() {
	localname=""
	if [ "$customclientlistloaded" != "1" ]; then
		customclientlist="$(nvram get custom_clientlist)" 2>/dev/null || customclientlist=""
		customclientlistloaded="1"
	fi
	if [ "$clientcontextloaded" != "1" ]; then
		clientwanip="$(nvram get wan0_ipaddr)" 2>/dev/null || clientwanip=""
		clientwgsip="$(nvram get wgs1_addr)" 2>/dev/null || clientwgsip=""
		clientwgsip="${clientwgsip%%/*}"
		clientvpnremote1="$(nvram get vpn_server1_remote)" 2>/dev/null || clientvpnremote1=""
		clientvpnremote2="$(nvram get vpn_server2_remote)" 2>/dev/null || clientvpnremote2=""
		clientcontextloaded="1"
	fi

	# Merlin stores custom clients as <display name>...MAC records. Extract the
	# name associated with this MAC, then remove characters unsafe for chart text.
	if [ -n "$macaddr" ] && [ -n "$customclientlist" ]; then
		localname="$(printf '%s\n' "$customclientlist" | awk -F '>' -v RS='<' -v mac="$macaddr" '
			toupper($2) == toupper(mac) {gsub(/[^a-zA-Z0-9.-]/, "", $1); print $1; exit}
		')" 2>/dev/null || localname=""
	fi
	
	# Fallback to dnsmasq leases
	if [ -z "$localname" ]; then
		localname="$(Read_Client_Leases | awk -v ip="$ipaddr" '$3 == ip { print $4; exit }')" 2>/dev/null || localname=""
	fi
	
	# If no name found, check OUI DB for MAC address
	if [ -z "$localname" ] || [ "$localname" = "*" ]; then
		localname=""
		if [ -n "$macaddr" ]; then
			macaddr2="$(printf '%s\n' "$macaddr" | awk '{ gsub(/:/, ""); print toupper(substr($0, 1, 6)) }')" 2>/dev/null || macaddr2=""
			if [ "$clientouiprepared" = "1" ]; then
				localname="$(awk -F '\t' -v prefix="$macaddr2" '$1 == prefix { print $2; exit }' "$clientouifile")" 2>/dev/null || localname=""
			else
				localname="$(awk -v prefix="\"$macaddr2\"" 'index($0, prefix) == 1 { value=$0; sub(/^[^:]*:[[:space:]]*"/, "", value); sub(/",?[[:space:]]*$/, "", value); print value; exit }' /www/ajax/ouiDB.json)" 2>/dev/null || localname=""
			fi
		fi
		# Additional checks for specific cases	
		if [ -z "$localname" ]; then
			case "$ipaddr" in
				"$clientwanip")
					localname="$model"
				;;
				"$clientwgsip")
					localname="Wireguard VPN Server"
				;;
				"$clientvpnremote1" | "$clientvpnremote2")
					localname="OpenVPN Server"
				;;
				*)
					localname="Unknown"
				;;
			esac
		fi
	fi
	
	# Truncate name if too long
	if [ "${#localname}" -gt 40 ]; then
		localname="$(printf '%.40s' "$localname")"
	fi
}

Manage_Device() {
	echo "[i] Looking for available partitions"

	# Build $@ = list of mountpoints whose fs is ext2/3/4, vfat, exfat or ntfs
	set --
	while read -r _ mnt fs _; do
		case "$fs" in
			ext2|ext3|ext4|tfat|exfat)
				set -- "$@" "$mnt"
				;;
		esac
	done < /proc/mounts

	# If none found, bail out
	if [ $# -eq 0 ]; then
		echo "[*] No compatible USB partitions found - exiting!"
		echo
		exit 1
	fi

	# Display numbered list
	idx=0
	for m in "$@"; do
		idx=$((idx + 1))
		echo "[$idx] --> $m"
	done

	# Prompt loop
	while :; do
		echo
		echo "Please enter partition number or 'e' to exit"
		printf "[1-%d]: " "$idx"
		read -r partitionNumber
		echo

		case "$partitionNumber" in
			e|exit)
				echo "[*] Exiting!"
				echo
				exit 0
			;;
			''|*[!0-9]*|0)
				echo "[*] Invalid partition number!"
			;;
			*)
				if [ "$partitionNumber" -ge 1 ] && [ "$partitionNumber" -le "$idx" ]; then
					choice=0
					for m in "$@"; do
						choice=$((choice + 1))
						if [ "$choice" -eq "$partitionNumber" ]; then
							device="$m"
							break
						fi
					done

					# Create a private probe exclusively; never touch or remove an
					# existing user file while checking the selected partition.
					deviceprobe="$device/.skynet-write-test.$$"
					if ! mkdir -m 700 "$deviceprobe" 2>/dev/null; then
						echo "[*] Writing to $device failed - try another"
						continue
					else
						rmdir "$deviceprobe" || return 1
						unset deviceprobe
						break
					fi
				else
					echo "[*] Invalid partition number!"
				fi
			;;
		esac
	done
	for tempfile in /tmp/skynet/maintenance.status.tmp.*; do
		[ -f "$tempfile" ] || continue
		temppid="${tempfile##*.}"
		[ "$temppid" = "$$" ] && continue
		[ -d "/proc/$temppid" ] || rm -f "$tempfile"
	done
}

Swap_Path_Is_Valid() {
	case "$swaplocation" in *'/../'*|*'/./'*|*'//'*) return 1 ;; /tmp/mnt/*/myswap.swp) ;; *) return 1 ;; esac
	# Restrict paths interpolated into hooks to literal mount-path characters.
	printf '%s\n' "$swaplocation" | grep -qE '^/tmp/mnt/[A-Za-z0-9_./ ()+-]+/myswap\.swp$'
}

Swap_File_Is_Manageable() {
	Swap_Path_Is_Valid && [ -f "$swaplocation" ] && [ ! -L "$swaplocation" ] \
		&& [ "$(readlink -f "$swaplocation" 2>/dev/null)" = "$swaplocation" ] || return 1
	# shellcheck disable=SC2012 # Fixed pathname; only its numeric size is read.
	swapfilebytes="$(ls -ln "$swaplocation" | awk '{print $5}')"
	case "$swapfilebytes" in ""|*[!0-9]*) return 1 ;; esac
	[ "$swapfilebytes" -ge 1073741824 ] || return 1
	swapactivekb="$(awk -v path="$swaplocation" '$2 == "file" {gsub(/\\040/, " ", $1); if ($1 == path) {print $3; exit}}' /proc/swaps)" || return 1
	if [ -n "$swapactivekb" ]; then [ "$swapactivekb" -ge 1048512 ]; return "$?"; fi
	# Inactive files remain manageable after a failed uninstall. Check the swap
	# header at the supported page boundaries without reading the whole file.
	for swappagesize in 4096 8192 16384 32768 65536; do
		[ "$(dd if="$swaplocation" bs=1 skip="$((swappagesize-10))" count=10 2>/dev/null)" != "SWAPSPACE2" ] || return 0
	done
	return 1
}

Prepare_Swap_Hook_Removal() {
	swapposttmp="$TMP_DIR/swap-post.$$"
	swapunmounttmp="$TMP_DIR/swap-unmount.$$"
	swapcreators="$TMP_DIR/swap-creators.$$"
	: > "$swapcreators" || return 1
	swapotheractive="$(awk -v path="$swaplocation" '$2 == "file" {gsub(/\\040/, " ", $1); if ($1 != path) other=1} END {print other+0}' /proc/swaps)" || return 1
	for swaphookfile in /jffs/scripts/post-mount /jffs/scripts/unmount; do
		[ ! -L "$swaphookfile" ] || return 1
	done
	if [ -f /jffs/scripts/post-mount ]; then
		cp -p /jffs/scripts/post-mount "$swapposttmp" || return 1
		awk -v path="$swaplocation" -v creators="$swapcreators" -v other="$swapotheractive" '
			function trim(v) {sub(/^[[:space:]]+/,"",v); sub(/[[:space:]]+$/,"",v); return v}
			{
				comment=index($0,"#"); cmd=trim(comment ? substr($0,1,comment-1) : $0); owner=comment ? trim(substr($0,comment+1)) : ""
				argument=cmd; sub(/^swapon[[:space:]]+/,"",argument)
				matched=(argument==path || argument=="\"" path "\"" || cmd=="[ -f \"" path "\" ] && swapon \"" path "\"")
				if(owner=="Skynet") {
					mount=path; sub(/\/myswap\.swp$/,"",mount)
					if(cmd=="[ \"$1\" != \"" mount "\" ] || [ ! -f \"" path "\" ] || swapon \"" path "\"") matched=1
					if(!other && cmd=="[ -f \"$1/myswap.swp\" ] && swapon \"$1/myswap.swp\"") matched=1
				}
				if(matched) {if(owner!="") print owner >> creators; next}
				print
			}
		' /jffs/scripts/post-mount > "$swapposttmp" || return 1
	else : > "$swapposttmp" || return 1; fi
	if [ -f /jffs/scripts/unmount ]; then
		cp -p /jffs/scripts/unmount "$swapunmounttmp" || return 1
		awk -v path="$swaplocation" -v creators="$swapcreators" -v post="$swapposttmp" -v other="$swapotheractive" '
			function trim(v) {sub(/^[[:space:]]+/,"",v); sub(/[[:space:]]+$/,"",v); return v}
			BEGIN {
				while((getline owner < creators)>0) removed[owner]=1
				close(creators)
				while((getline line < post)>0) {comment=index(line,"#"); cmd=trim(comment ? substr(line,1,comment-1) : line); if(cmd ~ /swapon[[:space:]]/ && comment) remaining[trim(substr(line,comment+1))]=1}
				close(post)
			}
			{
				comment=index($0,"#"); cmd=trim(comment ? substr($0,1,comment-1) : $0); owner=comment ? trim(substr($0,comment+1)) : ""
				if(cmd=="swapoff " path || cmd=="swapoff \"" path "\"" || cmd=="swapoff " path " 2>/dev/null" || cmd=="swapoff \"" path "\" 2>/dev/null") next
				if(!other && removed[owner] && !remaining[owner] && (cmd=="swapoff -a" || cmd=="swapoff -a 2>/dev/null")) next
				print
			}
		' /jffs/scripts/unmount > "$swapunmounttmp" || return 1
	fi
}

Maintain_Swap_Hook() {
	if awk '/^[[:space:]]*#/ {next} /swapon .*# Skynet[[:space:]]*$/ {found=1} END {exit !found}' /jffs/scripts/post-mount; then
		# Use the mount argument so USB label changes need no path repair.
		swaphook="[ -f \"\$1/myswap.swp\" ] && swapon \"\$1/myswap.swp\" # Skynet"
		if ! Check_Skynet_Hook /jffs/scripts/post-mount "$swaphook"; then
			Publish_Skynet_Hook /jffs/scripts/post-mount "$swaphook" || return 1
		fi
		swaphook='swapoff -a 2>/dev/null # Skynet'
		if ! Check_Skynet_Hook /jffs/scripts/unmount "$swaphook"; then
			Publish_Skynet_Hook /jffs/scripts/unmount "$swaphook" || return 1
		fi
	elif grep -q 'swapoff .*# Skynet' /jffs/scripts/unmount; then
		# Leave swap management to the script owning the post-mount entry.
		Publish_Skynet_Hook /jffs/scripts/unmount "" || return 1
	fi
	unset "swaphook"
}

Remove_Swap() {
	if ! Swap_File_Is_Manageable; then
		echo "[*] Standard USB SWAP File Required (myswap.swp, 1GB Minimum) - Existing Swap Retained"
		return 1
	fi
	Prepare_Swap_Hook_Removal || { echo "[*] Unable To Prepare SWAP Hook Cleanup - Existing Swap Retained"; return 1; }
	if awk -v path="$swaplocation" '$2 == "file" {gsub(/\\040/, " ", $1); if ($1 == path) found=1} END {exit !found}' /proc/swaps \
		&& ! swapoff "$swaplocation"; then
		echo "[*] Unable To Disable SWAP File - Existing File And Hooks Retained"
		return 1
	fi
	# Publish unmount first so a failed post-mount edit can be retried using its
	# existing creator label. Shared mount-relative hooks remain in place.
	for swaphookfile in /jffs/scripts/unmount /jffs/scripts/post-mount; do
		[ -f "$swaphookfile" ] || continue
		case "$swaphookfile" in */unmount) swaphooktmp="$swapunmounttmp" ;; *) swaphooktmp="$swapposttmp" ;; esac
		if ! cmp -s "$swaphooktmp" "$swaphookfile"; then
			swaphookpublish="${swaphookfile}.swap.$$"
			if ! cp -p "$swaphooktmp" "$swaphookpublish" || ! mv -f "$swaphookpublish" "$swaphookfile"; then
				rm -f "$swaphookpublish"
				echo "[*] Unable To Clean SWAP Hooks - File Retained"
				return 1
			fi
		fi
	done
	echo "[i] Removing SWAP File ($swaplocation)"
	rm -f "$swaplocation" || return 1
	swaplocation=""
	echo "[i] SWAP File Removed"
}

Create_Swap() {
	while :; do
		Show_Menu "Select SWAP File Size:" \
			"1GB" \
			"2GB (Recommended)" \
			"Exit"
		Prompt_Input "1-2" menu
		case "${menu:?}" in
			1)
				swapsize_kb=1048576
				break
			;;
			2)
				swapsize_kb=2097152
				break
			;;
			e|exit)
				echo "[*] Exiting!"
				echo
				exit 0
			;;
			*)
				Invalid_Option "$menu"
			;;
		esac
	done

	swaplocation="${device}/myswap.swp"
	Swap_Path_Is_Valid || { echo "[*] Unsupported SWAP File Path"; return 1; }

	# Never overwrite an existing swap file or disable another addon's swap.
	if [ -e "$swaplocation" ] || [ -L "$swaplocation" ]; then
		echo "[*] Existing SWAP File Detected ($swaplocation) - Exiting"
		return 1
	fi

	avail_kb=$(df -k "$device" | awk 'NR==2 {print $4}')
	case "$avail_kb" in ""|*[!0-9]*) echo "[*] Unable To Read Free Space"; return 1 ;; esac
	avail_mb=$(( avail_kb / 1024 ))
	if [ -z "$avail_kb" ] || [ "$avail_kb" -lt "$swapsize_kb" ]; then
		echo "[*] Not enough free space on $device (${avail_mb}MB available)"
		echo
		return 1
	fi

	swapsize_mb=$(( swapsize_kb / 1024 ))
	echo "[i] Creating ${swapsize_mb}MB swap file at $swaplocation"
	echo
	if ! (umask 077; dd if=/dev/zero bs=1M count="$swapsize_mb" of="$swaplocation" 2>/dev/null) \
		|| ! mkswap "$swaplocation" || ! swapon "$swaplocation"; then
		rm -f "$swaplocation"
		echo "[*] Failed To Create Or Enable SWAP File"
		return 1
	fi

	swaphook="[ -f \"\$1/myswap.swp\" ] && swapon \"\$1/myswap.swp\" # Skynet"
	if ! Publish_Skynet_Hook /jffs/scripts/post-mount "$swaphook"; then
		echo "[*] SWAP Enabled But Post-Mount Hook Could Not Be Updated"
		return 1
	fi

	Maintain_Swap_Hook || return 1

	echo
	echo "[i] Swap file created at $swaplocation"
	echo
}

####################
#- Menu Utilities -#
####################

Return_To_Menu() {
	unset "option1" "option2" "option3" "option4" "option5" "option3list" "option4list"
	Release_Lock
	trap - 0 INT TERM
	Cleanup_Runtime
	clear
	exec sh "$0"
}

Invalid_Option() {
	Ylow "[*] $1 Isn't An Option!"
	echo
}

Menu_Require_Running() {
	if ! Check_Running_State; then
		echo "[*] Skynet Not Running - Exiting"
		echo
		Return_To_Menu
		return 1   # indicate failure
	fi
	return 0       # Skynet is running
}

Prompt_Input() {
	case "$1" in
		[0-9]*-[0-9]*)
			if [ -t 1 ] || [ -t 2 ]; then
				printf 'Select \033[1;36m[%s or e]\033[0m: ' "$1"
			else
				printf 'Select [%s or e]: ' "$1"
			fi
		;;
		*)
			if [ -t 1 ] || [ -t 2 ]; then
				printf '\033[1;36m%s\033[0m: ' "$1"
			else
				printf '%s: ' "$1"
			fi
		;;
	esac
	read -r "$2"
	echo
}

Prompt_Typed() {
	promptvar="$1"
	promptlabel="${2:-$promptvar}"
	prompttext="${3:-}"

	[ -n "$prompttext" ] && echo "$prompttext"

	if [ -t 1 ] || [ -t 2 ]; then
		printf '\033[1;36m%s\033[0m: ' "$promptlabel"
	else
		printf '%s: ' "$promptlabel"
	fi
	read -r "${promptvar?}"
	promptstatus="$?"
	case "$promptstatus" in
		0) unset "promptvar" "promptlabel" "prompttext" "promptstatus"; return 0 ;;
		*) unset "promptvar" "promptlabel" "prompttext" "promptstatus"; return 1 ;;
	esac
}

Show_Menu() {
	# usage: Show_Menu "Title" "Opt1" "Opt2" ... ["Exit"]
	showmenutitle="$1"
	shift
	if [ -t 1 ] || [ -t 2 ]; then
		showmenucolor="1"
		printf '\033[1;36m%s\033[0m\n\n' "$showmenutitle"
	else
		showmenucolor="0"
		printf '%s\n\n' "$showmenutitle"
	fi

	showmenuexit=""
	showmenucount="$#"
	showmenuindex="1"

	for showmenuoption in "$@"; do
		if [ "$showmenuindex" -eq "$showmenucount" ] && [ "$showmenuoption" = "Exit" ]; then
			showmenuexit="$showmenuoption"
		else
			if [ "$showmenucolor" = "1" ]; then
				if [ "$showmenuindex" -lt "10" ]; then
					printf '  \033[1;36m[%s]\033[0m  %s\n' "$showmenuindex" "$showmenuoption"
				else
					printf '  \033[1;36m[%s]\033[0m %s\n' "$showmenuindex" "$showmenuoption"
				fi
			elif [ "$showmenuindex" -lt "10" ]; then
				printf '  [%s]  %s\n' "$showmenuindex" "$showmenuoption"
			else
				printf '  [%s] %s\n' "$showmenuindex" "$showmenuoption"
			fi
			showmenuindex=$((showmenuindex + 1))
		fi
	done

	if [ -n "$showmenuexit" ]; then
		echo
		if [ "$showmenucolor" = "1" ]; then
			printf '  \033[1;36m[e]\033[0m  %s\n' "$showmenuexit"
		else
			printf '  [e]  %s\n' "$showmenuexit"
		fi
	fi

	echo
	unset "showmenutitle" "showmenucolor" "showmenuexit" "showmenucount" "showmenuindex" "showmenuoption"
}

###################################
#- Logs, Configuration And WebUI -#
###################################

Sanitize_Action_Field() {
	# Action records are tab-separated. Flatten line breaks and control characters
	# so user comments cannot create extra fields or forged journal records.
	awk -v limit="${1:-0}" '
		BEGIN { ORS = "" }
		function emit(value) {
			if (limit > 0) value = substr(value, 1, limit - written)
			printf "%s", value
			written += length(value)
			if (limit > 0 && written >= limit) exit
		}
		{
			if (NR > 1) emit(" ")
			gsub(/[[:cntrl:]]/, " ")
			emit($0)
		}
	'
}

Queue_Action() {
	# A failed record remains a publication failure even if later records queue
	# successfully or the failed write left no file to publish.
	Append_Action_Record "$@" && return 0
	actionqueuefailed="1"
	return 1
}

Append_Action_Record() {
	# A1: epoch, timestamp, origin, result, area, operation, target, type,
	# subjects, detail and transaction ID. One row describes one committed batch.
	# Persistent history is intentionally silent until the router clock is trusted.
	Time_Is_Ready || return 0
	actionresult="$1"
	actionarea="$2"
	actionoperation="$3"
	actiontarget="$4"
	actiontype="$5"
	actionentries="$6"
	actiondetail="$7"
	case "$actionresult" in success|degraded|failed) ;; *) return 1 ;; esac
	case "$actionarea" in rules|iot|countries|feeds|settings|system) ;; *) return 1 ;; esac
	case "$actionoperation" in add|remove|enable|disable|refresh|update|restore|expire) ;; *) return 1 ;; esac
	case "$actiontarget" in ""|*[!A-Za-z0-9_-]*) return 1 ;; esac
	case "$actiontype" in ""|*[!A-Za-z0-9_-]*) return 1 ;; esac
	actionorigin="${SKYNET_ACTION_ORIGIN:-cli}"
	case "$actionorigin" in cli|menu|webui|cron|startup) ;; *) actionorigin="cli" ;; esac
	actionepoch="$(date +%s)" || return 1
	actiontimestamp="$(date '+%Y-%m-%d %H:%M:%S %z')" || return 1
	actiontransaction="${SKYNET_ACTION_TRANSACTION:-${actionepoch}.$$}"
	actionentries="$(Sanitize_Action_Field 8192 <<EOF
$actionentries
EOF
)" || return 1
	actiondetail="$(Sanitize_Action_Field 512 <<EOF
$actiondetail
EOF
)" || return 1
	actiontransaction="$(Sanitize_Action_Field 129 <<EOF
$actiontransaction
EOF
)" || return 1
	[ -n "$actionentries" ] || return 1
	[ "${#actiontransaction}" -le "128" ] || return 1
	actionqueue="${actionqueue:-$TMP_DIR/actions.$$}"
	[ -e "$actionqueue" ] || { printf '' > "$actionqueue" && chmod 600 "$actionqueue"; } || return 1
	printf 'A1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$actionepoch" "$actiontimestamp" "$actionorigin" "$actionresult" "$actionarea" \
		"$actionoperation" "$actiontarget" "$actiontype" "$actionentries" "$actiondetail" \
		"$actiontransaction" >> "$actionqueue"
}

Inspect_Action_File() {
	# Validate the A1 contract while counting records and their expected bytes.
	# The byte count detects a partial final line.
	[ -f "$1" ] && [ -s "$1" ] || return 1
	awk -F '\t' '
		function valid() {
			if ($1 == "A1" && NF == 12 && $2 ~ /^[0-9]+$/ \
				&& $3 != "" && length($3) <= 40 && $3 !~ /[[:cntrl:]]/ \
				&& $4 ~ /^(cli|menu|webui|cron|startup)$/ \
				&& $5 ~ /^(success|degraded|failed)$/ \
				&& $6 ~ /^(rules|iot|countries|feeds|settings|system)$/ \
				&& $7 ~ /^(add|remove|enable|disable|refresh|update|restore|expire)$/ \
				&& $8 ~ /^[A-Za-z0-9_-]+$/ && $9 ~ /^[A-Za-z0-9_-]+$/ \
				&& $10 != "" && length($10) <= 8192 && $10 !~ /[[:cntrl:]]/ \
				&& length($11) <= 512 && $11 !~ /[[:cntrl:]]/ \
				&& $12 != "" && length($12) <= 128 && $12 !~ /[[:cntrl:]]/) return 1
			return 0
		}
		BEGIN { clean = 1 }
		{ bytes += length($0) + 1; if (!valid()) clean = 0 }
		END {
			printf "%d %d\n", NR, bytes
			if (!clean || NR == 0) exit 1
		}
	' "$1"
}

Validate_Action_File() {
	Inspect_Action_File "$1" > /dev/null
}

Filter_Action_Files() {
	# Compaction accepts only complete records. A partial final write or damaged
	# row is discarded without affecting newer valid history.
	awk -F '\t' '
		function valid() {
			return $1 == "A1" && NF == 12 && $2 ~ /^[0-9]+$/ \
				&& $3 != "" && length($3) <= 40 && $3 !~ /[[:cntrl:]]/ \
				&& $4 ~ /^(cli|menu|webui|cron|startup)$/ \
				&& $5 ~ /^(success|degraded|failed)$/ \
				&& $6 ~ /^(rules|iot|countries|feeds|settings|system)$/ \
				&& $7 ~ /^(add|remove|enable|disable|refresh|update|restore|expire)$/ \
				&& $8 ~ /^[A-Za-z0-9_-]+$/ && $9 ~ /^[A-Za-z0-9_-]+$/ \
				&& $10 != "" && length($10) <= 8192 && $10 !~ /[[:cntrl:]]/ \
				&& length($11) <= 512 && $11 !~ /[[:cntrl:]]/ \
				&& $12 != "" && length($12) <= 128 && $12 !~ /[[:cntrl:]]/
		}
		valid()
	' "$@"
}

Publish_Actions_Locked() {
	[ -n "$actionqueue" ] && [ -s "$actionqueue" ] || return 0
	[ ! -L "$skynetevents" ] || { Log error -s "Refusing To Write Action History Through A Symbolic Link"; return 1; }
	[ ! -e "$skynetevents" ] || [ -f "$skynetevents" ] \
		|| { Log error -s "Action History Is Not A Regular File"; return 1; }
	actionmetrics="$(Inspect_Action_File "$actionqueue")"
	actioninspectstatus="$?"
	if [ "$actioninspectstatus" != "0" ]; then
		Log error -s "Invalid Action History Record Rejected"
		return 1
	fi
	IFS=' ' read -r actionlines actionsize <<EOF
$actionmetrics
EOF

	# The process-wide Skynet lock serializes publishers. Normal writes append;
	# the journal is rewritten only when either retention limit is reached.
	actioncompactneeded="0"
	if [ -f "$skynetevents" ]; then
		actioncurrentsize="$(wc -c < "$skynetevents" 2>/dev/null)"
		if [ -s "$skynetevents" ]; then
			actioncurrentmetrics="$(Inspect_Action_File "$skynetevents")"
			actioninspectstatus="$?"
			IFS=' ' read -r actioncurrentlines actionexpectedsize <<EOF
$actioncurrentmetrics
EOF
			if [ "$actioninspectstatus" != "0" ] || [ "$actionexpectedsize" != "$actioncurrentsize" ]; then
				actioncompactneeded="1"
			fi
		else
			actioncurrentlines="0"
			actionexpectedsize="0"
		fi
	else
		actioncurrentsize="0"
		actioncurrentlines="0"
		actionexpectedsize="0"
	fi
	for actionvalue in "$actionsize" "$actionlines" "$actioncurrentsize" "$actioncurrentlines" "$actionexpectedsize"; do
		case "$actionvalue" in ""|*[!0-9]*) Log error -s "Failed To Read Action History"; return 1 ;; esac
	done
	actionsize=$((actioncurrentsize + actionsize))
	actionlines=$((actioncurrentlines + actionlines))

	if [ "$actioncompactneeded" = "1" ] || [ "$actionsize" -gt "1048576" ] || [ "$actionlines" -gt "2000" ]; then
		actionpublishtmp="${skynetevents}.tmp.$$"
		actioncompacttmp="${skynetevents}.compact.$$"
		actiontrimtmp="${skynetevents}.trim.$$"
		rm -f "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp"
		if [ -f "$skynetevents" ]; then
			Filter_Action_Files "$skynetevents" "$actionqueue" > "$actionpublishtmp"
		else
			Filter_Action_Files "$actionqueue" > "$actionpublishtmp"
		fi
		actionfilterstatus="$?"
		if [ "$actionfilterstatus" != "0" ] || [ ! -s "$actionpublishtmp" ] \
			|| ! tail -n 2000 "$actionpublishtmp" > "$actioncompacttmp" || [ ! -s "$actioncompacttmp" ] \
			|| ! chmod 600 "$actioncompacttmp"; then
			rm -f "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp"
			Log error -s "Failed To Compact Action History - Existing History Retained"
			return 1
		fi
		actioncompactsize="$(wc -c < "$actioncompacttmp" 2>/dev/null)"
		case "$actioncompactsize" in
			""|*[!0-9]*)
				rm -f "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp"
				Log error -s "Failed To Compact Action History - Existing History Retained"
				return 1
			;;
		esac
		if [ "$actioncompactsize" -gt "1048576" ]; then
			if ! tail -c 1048576 "$actioncompacttmp" > "$actionpublishtmp" \
				|| ! sed '1d' "$actionpublishtmp" > "$actiontrimtmp" \
				|| [ ! -s "$actiontrimtmp" ] || ! chmod 600 "$actiontrimtmp" \
				|| ! mv -f "$actiontrimtmp" "$skynetevents"; then
				rm -f "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp"
				Log error -s "Failed To Compact Action History - Existing History Retained"
				return 1
			fi
			rm -f "$actioncompacttmp"
		else
			if ! mv -f "$actioncompacttmp" "$skynetevents"; then
				rm -f "$actionpublishtmp" "$actioncompacttmp" "$actiontrimtmp"
				Log error -s "Failed To Compact Action History - Existing History Retained"
				return 1
			fi
		fi
		rm -f "$actionpublishtmp"
		actioncompacttmp=""
		actiontrimtmp=""
	else
		if [ ! -f "$skynetevents" ]; then
			if ! printf '' > "$skynetevents" || ! chmod 600 "$skynetevents"; then
				rm -f "$skynetevents"
				Log error -s "Failed To Create Action History"
				return 1
			fi
		fi
		if ! cat "$actionqueue" >> "$skynetevents" || ! chmod 600 "$skynetevents"; then
			Log error -s "Failed To Record Action History"
			return 1
		fi
	fi
	rm -f "$actionqueue"
	actionqueue=""
	actionpublishtmp=""
	unset "actioncompactsize" "actioncompactneeded" "actionfilterstatus" "actioninspectstatus" \
		"actionmetrics" "actioncurrentmetrics" "actionexpectedsize" "actionsize" \
		"actionlines" "actioncurrentsize" "actioncurrentlines" "actionvalue"
	return 0
}

Publish_Actions() {
	if [ -n "$actionqueue" ] && [ -s "$actionqueue" ]; then
		Acquire_Log_Lock || { actionqueuefailed="1"; return 1; }
		Publish_Actions_Locked || actionqueuefailed="1"
		Release_Log_Lock
	fi
	if [ "${actionqueuefailed:-0}" = "1" ]; then
		Log error -s "Failed To Save Complete Action History"
		return 1
	fi
	return 0
}

Record_Actions() {
	Publish_Actions || Log info -s "Action History Unavailable - Change Applied"
	return 0
}

Discard_Actions() {
	[ -n "$actionqueue" ] && rm -f "$actionqueue"
	actionqueue=""
}

Publish_Failed_Actions() {
	[ -n "$actionqueue" ] && [ -s "$actionqueue" ] || return 0
	if ! Validate_Action_File "$actionqueue"; then
		Log error -s "Invalid Action History Record Rejected"
		return 1
	fi
	actionfailedtmp="$TMP_DIR/actions-failed.$$"
	awk -F '\t' '$1 == "A1" && $5 == "failed"' "$actionqueue" > "$actionfailedtmp" || return 1
	if [ -s "$actionfailedtmp" ]; then
		mv -f "$actionfailedtmp" "$actionqueue" && Publish_Actions
	else
		rm -f "$actionfailedtmp"
		Discard_Actions
	fi
}

History_SQLite() {
	# Native firmware locations only; command failures propagate to the caller.
	if [ -x /usr/sbin/sqlite3 ]; then /usr/sbin/sqlite3 "$@"
	else /usr/bin/sqlite3 "$@"; fi
}

History_Read() {
	# Accept SQL arguments or a generated batch on stdin. Stop at the first SQL
	# error so callers cannot publish an incomplete streamed result as success.
	[ -f "${skynetloc}/history.db" ] && [ ! -L "${skynetloc}/history.db" ] || return 1
	History_SQLite -readonly -batch -bail -noheader -cmd '.timeout 5000' -cmd 'PRAGMA trusted_schema=OFF;' \
		-separator "$(printf '\t')" "${skynetloc}/history.db" "$@"
}

History_Used_Size() {
	historysizebytes="$(History_Read 'SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;')" || return 1
	case "$historysizebytes" in ""|*[!0-9]*) return 1 ;; esac
	printf '%s\n' "$historysizebytes" | awk '{
		if ($1 >= 1048576) printf "%.1fMB\n", $1/1048576
		else if ($1 >= 1024) printf "%.1fKB\n", $1/1024
		else printf "%dB\n", $1
	}'
}

History_Write() {
	# SQL is generated internally; callers must never interpolate user text here.
	[ ! -L "${skynetloc}/history.db" ] || return 1
	printf '.bail on\n.timeout 5000\nPRAGMA trusted_schema=OFF;\nPRAGMA cache_size=-2048;\nPRAGMA synchronous=FULL;\n%s\n' "$1" \
		| History_SQLite -batch "${skynetloc}/history.db"
}

History_Ready() {
	[ -f "${skynetloc}/history.db" ] || return 1
	[ "$(History_Read "SELECT value FROM meta,pragma_user_version WHERE key='active' AND user_version=1;" 2>/dev/null)" = "1" ]
}

History_Initialize() (
	umask 077
	# Only the firmware SQLite is used. Existing databases are never silently
	# replaced when damaged or from an unsupported schema version.
	[ ! -L "${skynetloc}/history.db" ] || return 1
	[ ! -e "${skynetloc}/history.db" ] || [ -f "${skynetloc}/history.db" ] || return 1
	if [ -f "${skynetloc}/history.db" ]; then
		historyversion="$(History_Read 'PRAGMA user_version;' 2>/dev/null)" || return 1
		[ "$historyversion" != "1" ] || return 0
		# An interrupted first CREATE may leave an empty SQLite file. Retry only
		# that state; an unknown schema or damaged database is never reset.
		[ "$historyversion" = "0" ] \
			&& [ "$(History_Read 'SELECT COUNT(*) FROM sqlite_master;' 2>/dev/null)" = "0" ] \
			&& [ "$(History_Read 'PRAGMA quick_check;' 2>/dev/null)" = "ok" ] || return 1
		chmod 600 "${skynetloc}/history.db" || return 1
	fi
	History_Write "PRAGMA journal_mode=DELETE;
PRAGMA auto_vacuum=INCREMENTAL;
BEGIN IMMEDIATE;
CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,kind INTEGER NOT NULL,src INTEGER NOT NULL,dst INTEGER NOT NULL,proto INTEGER NOT NULL,sport INTEGER,dport INTEGER,len INTEGER NOT NULL,inif TEXT,outif TEXT,mac BLOB,flags INTEGER NOT NULL,icmp_type INTEGER,icmp_code INTEGER);
CREATE INDEX events_time ON events(ts,id);
CREATE INDEX events_source ON events(src,ts);
CREATE INDEX events_destination ON events(dst,ts);
CREATE TABLE hours(hour INTEGER NOT NULL,kind INTEGER NOT NULL,hits INTEGER NOT NULL,bytes INTEGER NOT NULL,PRIMARY KEY(hour,kind)) WITHOUT ROWID;
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE cursors(identity TEXT PRIMARY KEY,position INTEGER NOT NULL,anchor_size INTEGER NOT NULL,anchor TEXT NOT NULL,checked INTEGER NOT NULL) WITHOUT ROWID;
INSERT INTO meta VALUES('active','0');
PRAGMA user_version=1;
COMMIT;" >/dev/null || return 1
	chmod 600 "${skynetloc}/history.db"
)

History_Parse_Batch() {
	# History is best-effort: skip malformed/incomplete packet records without
	# blocking valid records or retrying the same rejected batch indefinitely.
	# RFC3164 omits its year and zone. Infer the most recent calendar year using
	# the router's trusted local date. Retain epochs; display formatting is separate.
	# Civil-date arithmetic avoids non-POSIX awk mktime() and per-record date forks.
	# SQLite converts local civil seconds with the router timezone rules before
	# storing UTC epochs, including the applicable historical daylight-saving offset.
	awk -v now="$historynow" -v year="$historyyear" -v zone="$historyzone" '
		function leap(y) { return y%4==0 && (y%100!=0 || y%400==0) }
		function epoch(y,m,d,h,n,s, days,i) {
			days=365*(y-1970)+int((y-1)/4)-int(1969/4)-int((y-1)/100)+int(1969/100)+int((y-1)/400)-int(1969/400)
			for(i=1;i<m;i++) days+=mdays[i]+(i==2 && leap(y))
			return (days+d-1)*86400+h*3600+n*60+s
		}
		function address(v,slot, a,i,n) {
			if(v!="" && v==last_address[slot]) return last_number[slot]
			if(v !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || split(v,a,".")!=4) return -1
			n=0; for(i=1;i<=4;i++) { if(a[i]>255) return -1; n=n*256+a[i] }
			last_address[slot]=v; last_number[slot]=n
			return n
		}
		function number(v,max) { return v ~ /^[0-9]+$/ && (v+0)<=max ? v+0 : "NULL" }
		function field(name, start,value,stop) {
			start=index($0," " name "="); if(!start) return ""
			value=substr($0,start+length(name)+2); stop=index(value," ")
			return stop ? substr(value,1,stop-1) : value
		}
		BEGIN {
			split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",months," ")
			split("31 28 31 30 31 30 31 31 30 31 30 31",mdays," ")
			for(i=1;i<=12;i++) month[months[i]]=i
			protocol["ICMP"]=1; protocol["IGMP"]=2; protocol["TCP"]=6; protocol["UDP"]=17; protocol["GRE"]=47; protocol["ESP"]=50; protocol["AH"]=51; protocol["UDPLITE"]=136
			split("FIN SYN RST PSH ACK URG ECE CWR",flagname," ")
			for(i=1;i<=8;i++) flagvalue[flagname[i]]=2^(i-1)
		}
		/kernel: (\[[^]]*\] )?\[BLOCKED - (INBOUND|OUTBOUND|INVALID|IOT|FIREWALL)\]/ {
			kind=index($0,"[BLOCKED - INBOUND]") ? 1 : index($0,"[BLOCKED - OUTBOUND]") ? 2 : index($0,"[BLOCKED - INVALID]") ? 3 : index($0,"[BLOCKED - IOT]") ? 4 : index($0,"[BLOCKED - FIREWALL]") ? 5 : 0
			m=month[$1]; d=$2; split($3,clock,":")
			if(!kind || !m || d !~ /^[0-9]+$/ || d<1 || d>mdays[m]+(m==2) || $3 !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ || clock[1]>23 || clock[2]>59 || clock[3]>59) next
			daykey=m SUBSEP d
			if(!(daykey in midnight)) {
				recordyear=year
				while(m==2 && d==29 && !leap(recordyear)) recordyear--
				midnight[daykey]=epoch(recordyear,m,d,0,0,0)
				if(midnight[daykey]>now+zone+86400) {
					recordyear--
					while(m==2 && d==29 && !leap(recordyear)) recordyear--
					midnight[daykey]=epoch(recordyear,m,d,0,0,0)
				}
			}
			ts=midnight[daykey]+clock[1]*3600+clock[2]*60+clock[3]
			src=address(field("SRC"),1); dst=address(field("DST"),2); p=field("PROTO")
			proto=p in protocol ? protocol[p] : number(p,255)
			input=field("IN"); output=field("OUT"); mac=field("MAC"); len=number(field("LEN"),65535)
			if(src<0 || dst<0 || proto=="NULL" || len=="NULL" || input ~ /[^A-Za-z0-9_.:@-]/ || output ~ /[^A-Za-z0-9_.:@-]/ || mac ~ /[^0-9a-fA-F:]/) next
			gsub(":","",mac); if(length(mac)%2) next
			flags=0; flagstart=index($0," RES=")
			if(proto==6 && flagstart) {
				flagtext=substr($0,flagstart+1); flagstop=index(flagtext," URGP=")
				if(flagstop) flagtext=substr(flagtext,1,flagstop-1)
				flagcount=split(flagtext,flagparts," ")
				for(i=1;i<=flagcount;i++) if(flagparts[i] in flagvalue) flags+=flagvalue[flagparts[i]]
			}
			# ICMP errors may quote a transport header; its ports and flags are not outer-packet fields.
			sport=(proto==6 || proto==17 || proto==136) ? number(field("SPT"),65535) : "NULL"
			dport=(proto==6 || proto==17 || proto==136) ? number(field("DPT"),65535) : "NULL"
			printf "%.0f\t%d\t%.0f\t%.0f\t%d\t%s\t%s\t%d\t%s\t%s\t%s\t%d\t%s\t%s\n",ts,kind,src,dst,proto,sport,dport,len,input,output,mac,flags,number(field("TYPE"),255),number(field("CODE"),255)
		}
	' "$1" > "$2"
}

History_Import_File() {
	[ -f "$1" ] || return 0
	# The open descriptor survives rotation. The anchor detects truncate/rewrite
	# even when the source has already grown beyond the previously committed size.
	exec 6< "$1" || return 1
	# shellcheck disable=SC2012 # Fixed descriptor path; only numeric inode/size fields are read.
	historyfileinfo="$(ls -linL /proc/self/fd/6 2>/dev/null | awk '{print $1 " " $6}')"
	historyidentity="$(df -P /proc/self/fd/6 | awk 'NR==2 {print $1}'):${historyfileinfo%% *}"
	case "$historyidentity" in ""|*[!A-Za-z0-9_/:.-]*) exec 6<&-; return 1 ;; esac
	if [ -n "${2:-}" ] && [ "$historyidentity" != "$2" ]; then exec 6<&-; return 1; fi
	historyfilesize="${historyfileinfo#* }"
	case "$historyfilesize" in ""|*[!0-9]*) exec 6<&-; return 1 ;; esac
	historycursor="$(History_Read "SELECT position||' '||anchor_size||' '||anchor FROM cursors WHERE identity='$historyidentity';")" || { exec 6<&-; return 1; }
	if [ -n "${2:-}" ] && [ -z "$historycursor" ]; then exec 6<&-; return 1; fi
	historyposition="${historycursor%% *}"
	historyanchorinfo="${historycursor#* }"
	historyanchorsize="${historyanchorinfo%% *}"
	historyanchor="${historyanchorinfo#* }"
	if [ -z "$historycursor" ]; then historyposition="0"; historyanchorsize="0"; historyanchor=""; fi
	case "$historyposition:$historyanchorsize" in *[!0-9:]*) exec 6<&-; return 1 ;; esac
	[ "$historyanchorsize" -le 256 ] || { exec 6<&-; return 1; }
	case "$historyanchor" in *[!0-9a-f]*) exec 6<&-; return 1 ;; esac
	if [ "$historyposition" -gt "$historyfilesize" ] || { [ "$historyanchorsize" -gt 0 ] \
		&& [ "$(tail -c "+$((historyposition-historyanchorsize+1))" /proc/self/fd/6 | head -c "$historyanchorsize" | md5sum | cut -d ' ' -f1)" != "$historyanchor" ]; }; then
		[ -z "${2:-}" ] || { exec 6<&-; return 1; }
		historyposition="0"
	fi
	# The committed tail anchor already proves an unchanged file is safe to
	# skip. The leading anchor is needed only while collecting another batch.
	if [ "$historyposition" -eq "$historyfilesize" ]; then exec 6<&-; return 0; fi
	historychecksize="$historyfilesize"; [ "$historychecksize" -le 256 ] || historychecksize="256"
	historycheckanchor="$(head -c "$historychecksize" /proc/self/fd/6 | md5sum | cut -d ' ' -f1)"
	historychunk="$TMP_DIR/history-chunk.$$"
	historysql="$TMP_DIR/history-batch.$$"
	historyparsed="$TMP_DIR/history-parsed.$$"
	historyimportstatus="0"
	while [ "$historyposition" -lt "$historyfilesize" ]; do
		historyremaining="$((historyfilesize-historyposition))"
		[ "$historyremaining" -le 524288 ] || historyremaining="524288"
		# Preserve an unfinished live syslog record for the next collection. The
		# retired legacy log has no writer, so its last record is complete at EOF.
		tail -c "+$((historyposition+1))" /proc/self/fd/6 | head -c "$historyremaining" > "$historychunk"
		historybytes="$(wc -c < "$historychunk")"
		if [ "$(tail -c 1 "$historychunk" | wc -l)" != "1" ]; then
			if [ "${3:-}" = "legacy" ] && [ "$historybytes" -eq "$((historyfilesize-historyposition))" ]; then
				printf '\n' >> "$historychunk" || { historyimportstatus="1"; break; }
			else
				if ! sed '$d' "$historychunk" > "$historyparsed" || ! mv -f "$historyparsed" "$historychunk"; then historyimportstatus="1"; break; fi
				historybytes="$(wc -c < "$historychunk")"
			fi
		fi
		[ "$historybytes" -gt 0 ] || break
		History_Parse_Batch "$historychunk" "$historyparsed" || { historyimportstatus="1"; break; }
		historynext="$((historyposition+historybytes))"
		if [ "$(head -c "$historychecksize" /proc/self/fd/6 | md5sum | cut -d ' ' -f1)" != "$historycheckanchor" ]; then historyimportstatus="1"; break; fi
		historyanchorsize="$historynext"; [ "$historyanchorsize" -le 256 ] || historyanchorsize="256"
		historyanchor="$(tail -c "+$((historynext-historyanchorsize+1))" /proc/self/fd/6 | head -c "$historyanchorsize" | md5sum | cut -d ' ' -f1)"
		{
			printf '.bail on\n.timeout 5000\nPRAGMA trusted_schema=OFF;\nPRAGMA cache_size=-2048;\nPRAGMA synchronous=FULL;\nBEGIN IMMEDIATE;\n'
			printf 'CREATE TEMP TABLE incoming AS SELECT ts,kind,src,dst,proto,sport,dport,len,inif,outif,mac,flags,icmp_type,icmp_code FROM events WHERE 0;\n'
			printf '.mode tabs\n.import "%s" incoming\n' "$historyparsed"
			printf '%s\n' "UPDATE incoming SET ts=CAST(strftime('%s',ts,'unixepoch','utc') AS INTEGER);"
			printf '%s\n' 'INSERT OR REPLACE INTO hours SELECT CAST(ts/3600 AS INTEGER)*3600,kind,COUNT(*)+COALESCE((SELECT hits FROM hours h WHERE h.hour=CAST(i.ts/3600 AS INTEGER)*3600 AND h.kind=i.kind),0),SUM(len)+COALESCE((SELECT bytes FROM hours h WHERE h.hour=CAST(i.ts/3600 AS INTEGER)*3600 AND h.kind=i.kind),0) FROM incoming i GROUP BY CAST(ts/3600 AS INTEGER),kind;'
			printf '%s\n' "INSERT INTO events(ts,kind,src,dst,proto,sport,dport,len,inif,outif,mac,flags,icmp_type,icmp_code) SELECT ts,kind,src,dst,proto,NULLIF(sport,'NULL'),NULLIF(dport,'NULL'),len,inif,outif,unhex(mac),flags,NULLIF(icmp_type,'NULL'),NULLIF(icmp_code,'NULL') FROM incoming;"
			printf "INSERT OR REPLACE INTO cursors VALUES('%s',%s,%s,'%s',%s);\n" "$historyidentity" "$historynext" "$historyanchorsize" "$historyanchor" "$historynow"
			printf "INSERT OR REPLACE INTO meta VALUES('collected','%s');\nCOMMIT;\n" "$historynow"
		} > "$historysql" || { historyimportstatus="1"; break; }
		# Finish policy work before committing the cursor. Otherwise a failed
		# private-address update is skipped forever on the next collection. The
		# update is idempotent if SQLite fails and this batch must be retried.
		Whitelist_Blocked_Private_IPs "$historychunk" || { historyimportstatus="1"; break; }
		History_SQLite -batch "${skynetloc}/history.db" < "$historysql" >/dev/null || { historyimportstatus="1"; break; }
		historyposition="$historynext"
	done
	exec 6<&-
	rm -f "$historychunk" "$historysql" "$historyparsed"
	return "$historyimportstatus"
}

Signal_Syslog_Writers() {
	# pidof returns a whitespace-separated PID list. Signal each PID explicitly
	# and continue after a vanished writer so every remaining logger is resumed.
	case "$1" in STOP|CONT) ;; *) return 2 ;; esac
	# Reject glob characters before word splitting can expand them as filenames.
	case "$2" in *[!0-9[:space:]]*) return 2 ;; esac
	syslogsignalstatus="0"
	for syslogsignalpid in $2; do
		case "$syslogsignalpid" in ""|0*|*[!0-9]*) return 2 ;; esac
		kill "-$1" "$syslogsignalpid" || syslogsignalstatus="1"
	done
	return "$syslogsignalstatus"
}

Syslog_File_In_Use() {
	# Both supported logger implementations can keep an old descriptor briefly
	# after replacement. Keep its hard link until neither writer can append to it.
	for syslogwriter in $(pidof syslogd syslog-ng); do
		for syslogfd in /proc/"$syslogwriter"/fd/*; do
			[ ! "$syslogfd" -ef "$1" ] || return 0
		done
	done
	return 1
}

Filter_Syslog_Cleanup() {
	# During uninstall discard only Skynet-owned messages. Generic firmware DROP
	# records remain in syslog; ordinary collection still archives those records.
	awk -v uninstall="${sysloguninstall:-0}" -v requirechange="${2:-0}" '
		/kernel: (\[[^]]*\] )?\[BLOCKED - (INBOUND|OUTBOUND|INVALID|IOT|FIREWALL)\]/ {removed=1; next}
		uninstall == 1 && /(^|[[:space:]])Skynet(\[[0-9]+\])?:/ {removed=1; next}
		uninstall != 1 && /kernel: DROP IN=/ {removed=1; next}
		{print}
		END {if (requirechange == 1 && !removed) exit 3}
	' "$1"
}

History_Drain_Syslog_Cleanup() (
	cleansource="$1"
	cleandir="${cleansource}.skynet-cleanup"
	[ -d "$cleandir" ] || return 0
	[ ! -L "$cleandir" ] || return 1
	# Finish an interrupted retirement after the original was already removed.
	if [ ! -e "$cleandir/original" ] && [ ! -L "$cleandir/original" ]; then
		rm -f "$cleandir/offset" "$cleandir/offset.tmp" "$cleandir/snapshot" "$cleandir/kept" "$cleandir/tail" "$cleandir/ready" || return 1
		rmdir "$cleandir"
		return "$?"
	fi
	[ -f "$cleandir/original" ] && [ ! -L "$cleandir/original" ] || return 1
	# A failed/interrupted replacement left the original pathname intact.
	if [ "$cleansource" -ef "$cleandir/original" ]; then
		rm -f "$cleandir/original" "$cleandir/offset" "$cleandir/offset.tmp" "$cleandir/snapshot" "$cleandir/kept" "$cleandir/tail" "$cleandir/ready" || return 1
		rmdir "$cleandir"
		return "$?"
	fi
	cleanoffset=""
	if [ -f "$cleandir/offset" ]; then IFS= read -r cleanoffset < "$cleandir/offset" || cleanoffset=""; fi
	# A missing checkpoint must not strand the retained inode. Database cursors
	# prevent duplicate block events; replay system messages rather than lose them.
	case "$cleanoffset" in ""|*[!0-9]*) cleanoffset="0" ;; esac
	if [ ! -f "$cleandir/ready" ] || [ -f "$cleandir/kept" ]; then
		# Rotation won the race before replacement. No retained prefix was
		# published, so preserve its system messages along with any late tail.
		cleanoffset="0"
		printf '0\n' > "$cleandir/offset" && rm -f "$cleandir/kept" && touch "$cleandir/ready" || return 1
	fi
	# Import late writes through the same inode checkpoint. Already saved packet
	# records cannot be imported twice, even if the logger rotated the source.
	if [ "${sysloguninstall:-0}" = "1" ]; then
		# Uninstall must not depend on SQLite, trusted time or retained history.
		cleancollectedposition="$(wc -c < "$cleandir/original")" || return 1
		[ "$cleancollectedposition" = "0" ] || [ "$(tail -c 1 "$cleandir/original" | wc -l)" = "1" ] || return 1
	else
		History_Import_File "$cleandir/original" || return 1
		cleancollectedposition="$historyposition"
	fi
	[ "$cleancollectedposition" -ge "$cleanoffset" ] || return 1
	if [ "$cleancollectedposition" -gt "$cleanoffset" ]; then
		tail -c "+$((cleanoffset+1))" "$cleandir/original" | head -c "$((cleancollectedposition-cleanoffset))" > "$cleandir/snapshot" || return 1
		[ "$(wc -c < "$cleandir/snapshot")" = "$((cleancollectedposition-cleanoffset))" ] || return 1
		Filter_Syslog_Cleanup "$cleandir/snapshot" > "$cleandir/tail" || return 1
		# Preserve unrelated messages appended to the old descriptor, too. Open
		# in append mode so this cannot overwrite concurrent writes to the new log.
		cat "$cleandir/tail" >> "$cleansource" || return 1
		printf '%s\n' "$cleancollectedposition" > "$cleandir/offset.tmp" \
			&& mv -f "$cleandir/offset.tmp" "$cleandir/offset" || return 1
		cleanoffset="$cleancollectedposition"
	fi
	if Syslog_File_In_Use "$cleandir/original"; then return 0; fi
	# An incomplete last line is retained for a later collection, never discarded.
	[ "$(wc -c < "$cleandir/original")" = "$cleanoffset" ] || return 0
	rm -f "$cleandir/original" "$cleandir/offset" "$cleandir/offset.tmp" "$cleandir/snapshot" "$cleandir/kept" "$cleandir/tail" "$cleandir/ready" || return 1
	rmdir "$cleandir"
)

History_Clean_Syslog_Source() (
	# Only the committed prefix is cleaned. Late writes remain in a hard-linked
	# original until collected; replacing the pathname never destroys that tail.
	cleansource="$(readlink -f "$1")" || return 1
	Validate_Syslog_Path "$cleansource" || return 1
	cleanidentity="$2"; cleanposition="$3"; cleananchorsize="$4"; cleananchor="$5"
	case "$cleanposition" in ""|*[!0-9]*) return 1 ;; 0) return 0 ;; esac
	cleandir="${cleansource}.skynet-cleanup"
	[ ! -e "$cleandir" ] && [ ! -L "$cleandir" ] || return 0
	cleanmarker="${TMP_DIR%/*}/syslog-clean.$(printf '%s' "$cleansource" | md5sum | cut -d ' ' -f1)"
	cleanprevious=""
	[ ! -f "$cleanmarker" ] || IFS= read -r cleanprevious < "$cleanmarker"
	[ "${sysloguninstall:-0}" = "1" ] || [ "$cleanprevious" != "$cleanidentity:$cleanposition:$cleananchor" ] || return 0
	mkdir -m 700 "$cleandir" || return 1
	if ! ln "$cleansource" "$cleandir/original"; then rmdir "$cleandir"; return 1; fi
	# Both paths are fixed; only the filesystem and numeric inode are read.
	# shellcheck disable=SC2012
	cleanactual="$(df -P "$cleandir/original" | awk 'NR==2 {print $1}'):$(ls -di "$cleandir/original" | awk '{print $1}')"
	[ "$cleanactual" = "$cleanidentity" ] || return 1
	printf '%s\n' "$cleanposition" > "$cleandir/offset" || return 1
	head -c "$cleanposition" "$cleandir/original" > "$cleandir/snapshot" || return 1
	[ "$(wc -c < "$cleandir/snapshot")" = "$cleanposition" ] || return 1
	if [ "$cleananchorsize" -gt 0 ]; then
		[ "$(tail -c "$cleananchorsize" "$cleandir/snapshot" | md5sum | cut -d ' ' -f1)" = "$cleananchor" ] || return 1
	fi
	cp -p "$cleandir/original" "$cleandir/kept" || return 1
	Filter_Syslog_Cleanup "$cleandir/snapshot" 1 > "$cleandir/kept"
	case "$?" in
		0) ;;
		3)
			printf '%s\n' "$cleanidentity:$cleanposition:$cleananchor" > "$cleanmarker" || return 1
			History_Drain_Syslog_Cleanup "$cleansource"
			return "$?"
		;;
		*) return 1 ;;
	esac
	touch "$cleandir/ready" || return 1
	# Stop logger rotation only for the final identity check and rename, not for
	# parsing or database work. A watchdog resumes writers if collection exits.
	cleanwriters="$(pidof syslogd syslog-ng)" || cleanwriters=""
	cleanwatchdog=""
	trap '[ -z "$cleanwriters" ] || Signal_Syslog_Writers CONT "$cleanwriters" 2>/dev/null; [ -z "$cleanwatchdog" ] || kill "$cleanwatchdog" 2>/dev/null; :' 0
	trap 'exit 1' INT TERM
	if [ -n "$cleanwriters" ]; then
		( trap - 0 INT TERM; exec 9>&- 8>&- 7>&- 6<&-; sleep 5; Signal_Syslog_Writers CONT "$cleanwriters" 2>/dev/null ) &
		cleanwatchdog="$!"
		Signal_Syslog_Writers STOP "$cleanwriters" || return 1
		cleanwait="0"
		while :; do
			cleanstopped="1"
			for cleanpid in $cleanwriters; do
				[ ! -e "/proc/$cleanpid/status" ] \
					|| grep -q '^State:[[:space:]]*T' "/proc/$cleanpid/status" || cleanstopped="0"
			done
			[ "$cleanstopped" = "0" ] || break
			[ "$cleanwait" -lt 2 ] || return 1
			sleep 1
			cleanwait=$((cleanwait + 1))
		done
	fi
	[ "$cleansource" -ef "$cleandir/original" ] || return 1
	mv -f "$cleandir/kept" "$cleansource" || return 1
	[ -z "$cleanwriters" ] || Signal_Syslog_Writers CONT "$cleanwriters" 2>/dev/null
	[ -z "$cleanwatchdog" ] || kill "$cleanwatchdog" 2>/dev/null
	cleanwriters=""; cleanwatchdog=""
	if pidof syslog-ng >/dev/null 2>&1; then killall -HUP syslog-ng 2>/dev/null || return 1; fi
	History_Drain_Syslog_Cleanup "$cleansource"
)

History_Collect() {
	Time_Is_Ready || return 0
	History_Initialize || { Log error "Failed To Initialize Firewall History - Existing Data Retained"; return 1; }
	historynow="$(date +%s)"; historyyear="$(date +%Y)"; historyzone="$(date +%z)"
	historyzone="$(printf '%s\n' "$historyzone" | awk '{ sign=substr($0,1,1)=="-" ? -1 : 1; print sign*(substr($0,2,2)*3600+substr($0,4,2)*60) }')"
	if ! History_Ready; then
		# Legacy logs are optional. Keep committed batches and skip anything that
		# cannot be converted; activation prevents retrying a broken log forever.
		historymigrated="0"
		if [ ! -L "$skynetlog" ] && History_Import_File "$skynetlog" "" legacy >/dev/null 2>&1 \
			&& { [ ! -s "$skynetlog" ] || [ "$historyposition" = "$historyfilesize" ]; }; then
			historymigrated="1"
		fi
		historyactivation="INSERT OR REPLACE INTO meta VALUES('active','1');"
		if [ "$historymigrated" = "1" ] && [ -s "$skynetlog" ]; then
			# Only fully imported originals are eligible for retirement.
			historyactivation="$historyactivation INSERT OR REPLACE INTO meta VALUES('legacy_pending','$historyidentity'); INSERT OR REPLACE INTO meta VALUES('legacy_time_inferred','1');"
		fi
		History_Write "BEGIN IMMEDIATE; $historyactivation COMMIT;" || return 1
		if [ "$historymigrated" != "1" ]; then Log info "Legacy Firewall History Skipped"
		elif [ -s "$skynetlog" ]; then Log info "Legacy Firewall History Imported - Missing Years Inferred From Router Date"; fi
	fi
	historypending="$(History_Read "SELECT value FROM meta WHERE key='legacy_pending';")" || return 1
	if [ -n "$historypending" ]; then
		if [ -e "$skynetlog" ] || [ -L "$skynetlog" ]; then
			if [ "$skynetlog" = "${skynetloc}/skynet.log" ] && [ -f "$skynetlog" ] && [ ! -L "$skynetlog" ] \
				&& History_Import_File "$skynetlog" "$historypending" legacy >/dev/null 2>&1 \
				&& [ "$historyposition" = "$historyfilesize" ] && [ "$(History_Read 'PRAGMA quick_check;')" = "ok" ]; then
				rm -f "$skynetlog" || Log info "Legacy Firewall Log Retained"
			else
				Log info "Remaining Legacy Firewall History Skipped"
			fi
		fi
		# An interrupted migration must not keep blocking new history collection.
		History_Write "DELETE FROM meta WHERE key='legacy_pending';" || return 1
	fi
	historycollectstatus="0"
	for historysource in "$syslog1loc" "$syslogloc"; do
		if [ -e "$historysource" ] || [ -L "$historysource" ]; then
			historysource="$(readlink -f "$historysource")" || { historycollectstatus="1"; continue; }
		else
			# BusyBox readlink requires the final component to exist. A rotated
			# log may not exist yet; still drain any retained cleanup beside it.
			historysourcedir="$(readlink -f "${historysource%/*}")" || { historycollectstatus="1"; continue; }
			historysource="$historysourcedir/${historysource##*/}"
		fi
		History_Drain_Syslog_Cleanup "$historysource" \
			|| { Log error "Failed To Collect Pending Syslog Cleanup ($historysource) - Original Retained"; historycollectstatus="1"; }
		[ -f "$historysource" ] || continue
		History_Import_File "$historysource" \
			|| { Log error "Failed To Collect Firewall History ($historysource) - Source Log Retained"; historycollectstatus="1"; continue; }
		History_Clean_Syslog_Source "$historysource" "$historyidentity" "$historyposition" "$historyanchorsize" "$historyanchor" \
			|| { Log error "Failed To Clean Collected Syslog Records ($historysource) - Original Retained"; historycollectstatus="1"; }
	done
	return "$historycollectstatus"
}

History_Prune() {
	History_Ready || return 1
	Time_Is_Ready || return 0
	historyprunenow="$(date +%s)"
	# Hourly totals were committed alongside each event. Pruning details never
	# adds them again. Empty runs touch no database pages.
	History_Write "BEGIN IMMEDIATE;
DELETE FROM events WHERE ts<$((historyprunenow-604800));
DELETE FROM hours WHERE hour<$((historyprunenow-7776000));
COMMIT;" || return 1
	historybudget="$((logsize*1024*1024))"
	historyprunepasses="0"
	while [ "$historyprunepasses" -lt 8 ]; do
		# Count rows only when occupied pages exceed the budget. The common idle
		# check reads page metadata without scanning the retained event indexes.
		historycapacity="$(History_Read "SELECT used || ' ' || CASE WHEN used>$historybudget THEN
(SELECT min(total,CAST(total*1.0*(used-$historybudget)/used AS INTEGER)+256) FROM (SELECT count(*) AS total FROM events))
ELSE 0 END FROM (SELECT (page_count-freelist_count)*page_size AS used FROM pragma_page_count,pragma_freelist_count,pragma_page_size);")" || return 1
		historyused="${historycapacity%% *}"
		historydeletecount="${historycapacity#* }"
		[ "$historyused" -gt "$historybudget" ] || break
		[ "$historydeletecount" -gt 0 ] || { Log error "Firewall History Metadata Exceeds Storage Budget"; return 1; }
		# Delete an estimated excess in one transaction, then recheck actual page
		# use. The small margin avoids one SQLite process for every few old rows.
		History_Write "BEGIN IMMEDIATE;
CREATE TEMP TABLE expired AS SELECT id,ts FROM events ORDER BY ts,id LIMIT $historydeletecount;
INSERT OR REPLACE INTO meta SELECT 'limited_until',CAST(MAX(ts)+604800 AS TEXT) FROM expired;
DELETE FROM events WHERE id IN (SELECT id FROM expired);
COMMIT;" || return 1
		historyprunepasses="$((historyprunepasses+1))"
	done
	if [ "$historyused" -gt "$historybudget" ]; then
		historyused="$(History_Read 'SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;')" || return 1
	fi
	[ "$historyused" -le "$historybudget" ] || { Log error "Firewall History Retention Pending - Storage Budget Not Yet Reached"; return 1; }
	# Incremental vacuum releases only free pages; it does not rebuild the DB.
	# Do this only after the file exceeds its budget, not on every collection.
	# shellcheck disable=SC2012 # One fixed filename; only its numeric size field is read.
	historyphysical="$(ls -ln "${skynetloc}/history.db" | awk '{print $5}')"
	if [ "$historyphysical" -gt "$historybudget" ]; then History_Write 'PRAGMA incremental_vacuum;' || return 1; fi
	History_Write "INSERT OR IGNORE INTO meta VALUES('limited','0');
UPDATE meta SET value=CASE WHEN CAST(COALESCE((SELECT value FROM meta WHERE key='limited_until'),'0') AS INTEGER)>$historyprunenow THEN '1' ELSE '0' END
WHERE key='limited' AND value<>CASE WHEN CAST(COALESCE((SELECT value FROM meta WHERE key='limited_until'),'0') AS INTEGER)>$historyprunenow THEN '1' ELSE '0' END;" || return 1
	return 0
}

History_Clear() {
	# Keep source checkpoints so an explicit clear cannot re-import old syslog.
	historyclearlock="${log_lock_held:-0}"
	Acquire_Log_Lock || return 1
	historyclearstatus="0"
	if ! History_Ready || ! History_Write 'BEGIN IMMEDIATE; DELETE FROM events; DELETE FROM hours; COMMIT;'; then historyclearstatus="1"; fi
	[ "$historyclearlock" = "1" ] || Release_Log_Lock
	return "$historyclearstatus"
}

Reset_Statistics() {
	if ! History_Clear; then
		Queue_Action failed system remove statistics history "Block history" "Unable to clear recorded statistics" \
			|| Log error -s "Failed To Queue Statistics Reset Failure"
		Publish_Failed_Actions || Log error -s "Failed To Record Statistics Reset Failure"
		return 1
	fi
	Queue_Action success system remove statistics history "Block history" "" \
		|| Log error -s "Failed To Queue Statistics Reset Action"
	Record_Actions
}

Archive_Block_Logs() {
	# Pre-NTP records are deliberately left in the source log and are never copied
	# into persistent Skynet history with an untrusted timestamp.
	Time_Is_Ready || return 0
	Acquire_Log_Lock || return 1
	History_Collect
	archivehistorystatus="$?"
	Release_Log_Lock
	return "$archivehistorystatus"
}

Enforce_Log_Limit_Locked() {
	# History activation waits for trusted timestamps; protection changes do not.
	Time_Is_Ready || return 0
	History_Prune
}

Enforce_Log_Limit() {
	Acquire_Log_Lock || return 1
	Enforce_Log_Limit_Locked
	loglimitstatus="$?"
	Release_Log_Lock
	return "$loglimitstatus"
}


Purge_Logs() {
	purgehistorystatus="0"
	Archive_Block_Logs || purgehistorystatus="1"
	Enforce_Log_Limit || purgehistorystatus="1"
	return "$purgehistorystatus"
}

Refresh_History() {
	historyrefreshfailed="0"
	if ! Purge_Logs "$@"; then
		historyrefreshfailed="1"
		Log info -s "History Refresh Deferred - Source Logs Retained"
	fi
	return 0
}

Drain_Uninstall_Syslog() (
	# syslog-ng may briefly retain the replaced descriptor after its HUP.
	# Do not leave its late system messages stranded when Skynet is removed.
	uninstalldrainattempt="0"
	while [ "$uninstalldrainattempt" -lt 5 ]; do
		History_Drain_Syslog_Cleanup "$1" || return 1
		[ -d "${1}.skynet-cleanup" ] || return 0
		sleep 1
		uninstalldrainattempt=$((uninstalldrainattempt + 1))
	done
	return 1
)

Purge_Uninstall_Syslog() (
	Acquire_Log_Lock || return 1
	sysloguninstall="1"
	uninstallcleaned="$TMP_DIR/uninstall-syslogs"
	: > "$uninstallcleaned" || return 1
	# Include the router's standard logs when Scribe/custom sources are selected.
	# Resolve aliases and avoid processing the same pathname twice.
	if [ "$#" = "0" ]; then
		set -- "$syslog1loc" "$syslogloc" /tmp/syslog.log-1 /tmp/syslog.log /jffs/syslog.log-1 /jffs/syslog.log
	fi
	for uninstallsource do
		[ -e "$uninstallsource" ] || [ -L "$uninstallsource" ] || [ -d "${uninstallsource}.skynet-cleanup" ] || continue
		# Merlin may create the rotated-log alias before its target exists.
		if [ -L "$uninstallsource" ] && [ ! -e "$uninstallsource" ]; then
			[ ! -e "${uninstallsource}.skynet-cleanup" ] || return 1
			continue
		fi
		if [ -e "$uninstallsource" ] || [ -L "$uninstallsource" ]; then
			uninstallsource="$(readlink -f "$uninstallsource")" || return 1
		else
			uninstallparent="$(readlink -f "${uninstallsource%/*}")" || return 1
			uninstallsource="$uninstallparent/${uninstallsource##*/}"
		fi
		Validate_Syslog_Path "$uninstallsource" || return 1
		grep -qxF "$uninstallsource" "$uninstallcleaned" && continue
		printf '%s\n' "$uninstallsource" >> "$uninstallcleaned" || return 1
		Drain_Uninstall_Syslog "$uninstallsource" || return 1
		[ -e "$uninstallsource" ] || continue
		[ -f "$uninstallsource" ] || return 1
		uninstallposition="$(wc -c < "$uninstallsource")" || return 1
		[ "$uninstallposition" = "0" ] || [ "$(tail -c 1 "$uninstallsource" | wc -l)" = "1" ] || return 1
		# shellcheck disable=SC2012 # Fixed pathname; only its numeric inode is read.
		uninstallidentity="$(df -P "$uninstallsource" | awk 'NR==2 {print $1}'):$(ls -di "$uninstallsource" | awk '{print $1}')"
		History_Clean_Syslog_Source "$uninstallsource" "$uninstallidentity" "$uninstallposition" 0 "" || return 1
		Drain_Uninstall_Syslog "$uninstallsource" || return 1
	done
)

Command_Summary_Label() {
	# Log command structure, never raw URLs, comments, paths or submitted values.
	case "$1" in
		ban|unban|whitelist|banmalware|rules|settings|debug|stats|import|update|amtmupdate|save|persist|maintenance|collect|start|restart|disable|install|uninstall) summarylabel="$1" ;;
		*) summarylabel="unknown" ;;
	esac
	case "$1" in
		ban|unban|whitelist|banmalware|rules|settings|debug|stats|import|update|amtmupdate)
			case "$2" in
				ip|range|domain|asn|country|comment|malware|nomanual|all|vpn|shared|refresh|remove|view|status|sources|add|exclude|reset|check|-f|blacklist|whitelist|watch|info|genstats|clean|swap|backup|restore|run|search|autoupdate|banmalware|logmode|loginvalid|logfirewall|logsize|filter|unbanprivate|banaiprotect|securemode|extendedstats|syslog|syslog1|iot|iotlogging|lookupcountry|cdnwhitelist|webui)
					summarylabel="$summarylabel $2"
				;;
			esac
		;;
	esac
	case "$1:$2" in
		settings:*|whitelist:remove|ban:country|stats:search|stats:remove)
			case "$3" in
				enable|disable|all|inbound|outbound|daily|weekly|auto|ban|unban|ports|proto|view|ip|range|domain|asn|refresh|status|actions|reason|port|malware|manualbans|device)
					summarylabel="$summarylabel $3"
				;;
			esac
		;;
	esac
	printf '%s' "$summarylabel"
}

WebUI_Summary_Label() {
	case "$webuiaction" in
		SkynetStats) printf 'debug genstats' ;;
		SkynetStatsReset) printf 'stats reset' ;;
		SkynetBackup) printf 'debug backup' ;;
		SkynetRestore) printf 'debug restore' ;;
		SkynetRestart) printf 'restart' ;;
		SkynetSettings|apply) printf 'settings apply' ;;
		SkynetIOT|iot) printf 'settings iot apply' ;;
		SkynetBanMalware|banmalware)
			printf 'banmalware'
			case "$webuifeedaction" in refresh|selection|add|remove|template) printf ' %s' "$webuifeedaction" ;; esac
		;;
		SkynetCountries|countries)
			if [ "$webuicountryrefresh" = "1" ]; then printf 'ban country refresh'
			elif [ -z "$webuicountries" ]; then printf 'unban country'
			else printf 'ban country'; fi
		;;
		SkynetRules|rules)
			printf 'rules'
			case "$webuiruleoperation" in
				refresh|remove) printf ' %s' "$webuiruleoperation" ;;
				add)
					printf ' add'
					case "$webuiruleaction" in ban|unban|whitelist) printf ' %s' "$webuiruleaction" ;; esac
					case "$webuirulemode" in ip|range|domain|asn) printf ' %s' "$webuirulemode" ;; esac
				;;
			esac
		;;
	esac
}

Print_Command_Summary() {
	oldips="${summaryoldips:-${blacklist1count:-0}}"
	oldranges="${summaryoldranges:-${blacklist2count:-0}}"
	Update_Block_Counts
	blacklist1count="${blacklist1count:-0}"
	blacklist2count="${blacklist2count:-0}"
	hits1="0"
	hits2="0"
	unset fail
	if Check_IPTables; then
		hitcounts="$({ iptables -xnvL PREROUTING -t raw; iptables -xnvL OUTPUT -t raw; } 2>/dev/null | awk '
			index($0, "LOG") == 0 && index($0, "Skynet-Master src") { inbound += $1 }
			index($0, "LOG") == 0 && index($0, "Skynet-Master dst") { outbound += $1 }
			END { print inbound + 0, outbound + 0 }
		')"
		hitcounts="${hitcounts:-0 0}"
		hits1="${hitcounts%% *}"
		hits2="${hitcounts#* }"
		[ "$filtertraffic" = "outbound" ] && hits1="0"
		[ "$filtertraffic" = "inbound" ] && hits2="0"
	fi
	ftime="$(($(Uptime_Seconds) - stime))"
	ipdelta="$((blacklist1count - oldips))"
	rangedelta="$((blacklist2count - oldranges))"
	case "$ipdelta" in -*) newips="$ipdelta" ;; *) newips="+$ipdelta" ;; esac
	case "$rangedelta" in -*) newranges="$rangedelta" ;; *) newranges="+$rangedelta" ;; esac
	if [ "$1" = "minimal" ]; then
		# Only print log to terminal
		Grn "$blacklist1count IPs (${newips}) -- $blacklist2count Ranges Banned (${newranges}) || $hits1 Inbound -- $hits2 Outbound Connections Blocked!"
	else
		summaryorigin="${SKYNET_ACTION_ORIGIN:-cli}"
		case "$summaryorigin" in cli|menu|webui|cron|startup) ;; *) summaryorigin="cli" ;; esac
		summarycommand="$(Command_Summary_Label "$@")"
		summaryresult=""
		if [ "$1:$2" = "rules:refresh" ] && [ "$rulerefreshresult" = "degraded" ]; then summaryresult=" [degraded]"; fi
		if [ "${commandfailed:-${dispatchstatus:-0}}" != "0" ]; then summaryresult=" [failed]"; fi
		if [ "$webuisummary" = "1" ]; then
			summarycommand="$(WebUI_Summary_Label)"
			case "${settingsresult%%:*}" in
				success|warning|degraded|busy|validation|stale|error|time|conflict|unavailable) summaryresult="${settingsresult%%:*}" ;;
				*) summaryresult="error" ;;
			esac
			if [ "${commandfailed:-$dispatchstatus}" != "0" ] && [ "$summaryresult" = "success" ]; then summaryresult="error"; fi
			summaryresult=" [$summaryresult]"
		fi
		logz="[#] $blacklist1count IPs (${newips}) -- $blacklist2count Ranges Banned (${newranges}) || $hits1 Inbound -- $hits2 Outbound Connections Blocked! [$summaryorigin: $summarycommand]${summaryresult} [${ftime}s]"
		# Workers still update counts, but their WebUI dispatcher logs the complete
		# request once, including direct rule/IoT edits and the final result.
		if [ -n "$SKYNET_WEBUI_REQUEST" ]; then printf '%s\n' "$logz"; else Log "$logz"; fi
	fi
}


Load_Config() {
	[ -f "$skynetcfg" ] || return 1
	if [ "$1" = "fresh" ]; then
		# A restored older config may omit settings present in the running process.
		# Clear only persisted values; paths, locks and transaction state stay live.
		unset model localver swaplocation blacklist1count blacklist2count customlisturl customlist2url \
			banmalwarelastupdated countrylist excludelists autoupdate banmalwareupdate banmalwarehour forcebanmalwareupdate \
			filtertraffic unbanprivateip banaiprotect securemode cdnwhitelist iotblocked iotlogging iotports iotproto \
			logmode loginvalid logfirewall logsize extendedstats syslogmode syslogloc syslog1loc lookupcountry displaywebui fastswitch \
			configlegacyexclusions configlegacyports
	fi
	syslogmode=""
	# skynet.cfg is generated exclusively by Write_Config. Keep the saved version
	# as the upgrade marker until startup migration completes successfully.
	# shellcheck disable=SC1090
	. "$skynetcfg"
	configpreviousver="$localver"
	configcurrentver="$(Filter_Version < "$0")"
	configchanged="0"
	upgradefrom=""
	case "$configpreviousver" in
		v8.*) upgradefrom="$configpreviousver"; configchanged="1" ;;
		v9.*) [ "$configpreviousver" = "$configcurrentver" ] || configchanged="1" ;;
		*) Log error -s "Unsupported Saved Version - Only v8 Upgrades And v9 Data Are Supported"; return 1 ;;
	esac
	localver="$configcurrentver"

	# Invalid or missing values use conservative defaults and never enable a
	# protection feature implicitly.
	case "$blacklist1count" in ""|*[!0-9]*) blacklist1count="0"; configchanged="1" ;; esac
	case "$blacklist2count" in ""|*[!0-9]*) blacklist2count="0"; configchanged="1" ;; esac
	case "$banmalwarelastupdated" in "") ;; *[!0-9]*) banmalwarelastupdated=""; configchanged="1" ;; esac
	case "$autoupdate" in enabled|disabled) ;; *) autoupdate="disabled"; configchanged="1" ;; esac
	case "$banmalwareupdate" in daily|weekly|disabled) ;; *) banmalwareupdate="disabled"; configchanged="1" ;; esac
	case "$banmalwarehour" in auto|[0-9]|1[0-9]|2[0-3]) ;; *) banmalwarehour="auto"; configchanged="1" ;; esac
	case "$forcebanmalwareupdate" in enabled|disabled) ;; *) forcebanmalwareupdate="disabled"; configchanged="1" ;; esac
	case "$logmode" in enabled|disabled) ;; *) logmode="disabled"; configchanged="1" ;; esac
	case "$loginvalid" in enabled|disabled) ;; *) loginvalid="disabled"; configchanged="1" ;; esac
	case "$logfirewall" in enabled|disabled) ;; *) logfirewall="disabled"; configchanged="1" ;; esac
	case "$filtertraffic" in all|inbound|outbound) ;; *) filtertraffic="all"; configchanged="1" ;; esac
	case "$unbanprivateip" in enabled|disabled) ;; *) unbanprivateip="disabled"; configchanged="1" ;; esac
	case "$banaiprotect" in enabled|disabled) ;; *) banaiprotect="disabled"; configchanged="1" ;; esac
	case "$securemode" in enabled|disabled) ;; *) securemode="disabled"; configchanged="1" ;; esac
	case "$extendedstats" in enabled|disabled) ;; *) extendedstats="disabled"; configchanged="1" ;; esac
	case "$iotblocked" in enabled|disabled) ;; *) iotblocked="disabled"; configchanged="1" ;; esac
	case "$iotlogging" in enabled|disabled) ;; *) iotlogging="disabled"; configchanged="1" ;; esac
	case "$iotproto" in udp|tcp|all) ;; *) iotproto="udp"; configchanged="1" ;; esac
	case "$lookupcountry" in enabled|disabled) ;; *) lookupcountry="disabled"; configchanged="1" ;; esac
	case "$cdnwhitelist" in enabled|disabled) ;; *) cdnwhitelist="disabled"; configchanged="1" ;; esac
	case "$displaywebui" in enabled|disabled) ;; *) displaywebui="disabled"; configchanged="1" ;; esac
	configlogsize="$(Normalize_Log_Size "$logsize")" \
		|| configlogsize="$(printf '%s\n' "$logsize" | awk 'END {print (NR == 1 && $0 ~ /^[0-9]+$/ && $0+0 > 200 ? 200 : 10)}')"
	if [ "$logsize" != "$configlogsize" ]; then logsize="$configlogsize"; configchanged="1"; fi
	[ -n "$syslogloc" ] || { syslogloc="/tmp/syslog.log"; configchanged="1"; }
	[ -n "$syslog1loc" ] || { syslog1loc="/tmp/syslog.log-1"; configchanged="1"; }
	case "$syslogmode" in
		auto|custom) ;;
		*) syslogmode="auto"; configchanged="1" ;;
	esac
	Resolve_Syslog_Sources

	if [ -n "$countrylist" ] || V8_Upgrade_Pending; then
		# Country codes are lowercase, unique and space separated. If an older
		# value is malformed, recover the authoritative selection from IPSet
		# comments such as: comment "Country: au".
		configoldlist="$countrylist"
		configinvalid="0"
		configlower="$countrylist"
		if V8_Upgrade_Pending; then configlower="$(printf '%s\n' "$countrylist" | tr 'A-Z,|' 'a-z  ')"; fi
		if countrylist="$(Normalize_List "$configlower")"; then
			:
		else
			countrylist=""
			configinvalid="1"
		fi
		for configitem in $countrylist; do
			case "$configitem" in [a-z][a-z]) Is_Country_Code "$configitem" || configinvalid="1" ;; *) configinvalid="1" ;; esac
		done
		if [ "$configinvalid" = "1" ] || [ -z "$countrylist" ]; then
			configcountrycandidates=""
			if V8_Upgrade_Pending; then
				configcountrycandidates="$(sed -n '/^add Skynet-BlockedRanges /s~.*comment "Country: \([A-Za-z][A-Za-z]\)".*~\1~p' "$skynetipset" 2>/dev/null | awk '{ value = tolower($0); if (!seen[value]++) { if (output != "") output = output " "; output = output value } } END { print output }')"
			fi
			countrylist=""
			for configitem in $configcountrycandidates; do
				Is_Country_Code "$configitem" || continue
				countrylist="${countrylist}${countrylist:+ }$configitem"
			done
			configchanged="1"
		elif [ "$countrylist" != "$configoldlist" ]; then
			configchanged="1"
		fi
	fi
	if [ -n "$excludelists" ]; then
		# Exclusions are exact filter-list basenames, never regular expressions.
		configoldlist="$excludelists"
		if V8_Upgrade_Pending; then excludelists="$(printf '%s\n' "$excludelists" | tr '|' ' ')"; fi
		configinvalid="0"
		if ! excludelists="$(Normalize_List "$excludelists")"; then
			excludelists=""
			configinvalid="1"
		fi
		for configitem in $excludelists; do
			case "$configitem" in ""|*[!A-Za-z0-9._-]*) configinvalid="1" ;; esac
		done
		if [ "$configinvalid" = "1" ]; then
			excludelists=""
			configlegacyexclusions="1"
			configchanged="1"
		elif [ "$excludelists" != "$configoldlist" ]; then
			configchanged="1"
		fi
	fi
	if [ -z "$iotports" ] && [ "$iotproto" != "udp" ]; then
		# An empty list paired with a non-UDP protocol is stored as an explicit
		# port 123 policy; the canonical empty policy remains UDP NTP.
		iotports="123"
		configchanged="1"
	elif [ "$iotports" != "none" ] && [ -n "$iotports" ]; then
		# Stored ports are normalized to the space-separated configuration format.
		# iptables multiport accepts no more than 15 ports.
		configoldlist="$iotports"
		if V8_Upgrade_Pending; then iotports="$(printf '%s\n' "$iotports" | tr ',' ' ')"; fi
		configinvalid="0"
		if ! iotports="$(Normalize_List "$iotports")"; then
			iotports=""
			configinvalid="1"
		fi
		configcount="0"
		for configitem in $iotports; do
			configcount=$((configcount + 1))
			printf '%s\n' "$configitem" | Is_Port || configinvalid="1"
		done
		[ "$configcount" -le "15" ] || configinvalid="1"
		if [ "$configinvalid" = "1" ]; then
			iotports=""
			configlegacyports="1"
			configchanged="1"
		elif [ "$iotports" != "$configoldlist" ]; then
			configchanged="1"
		fi
	fi
	unset "configoldlist" "configlower" "configinvalid" "configcount" "configitem"
}

Migrate_V8_Action_History() {
	# Preserve v8 text once in the structured journal. Epoch zero explicitly
	# records its unknown year; retries retain already converted A1 records.
	[ ! -L "$skynetevents" ] || return 1
	[ -s "$skynetevents" ] || return 0
	actionpublishtmp="${skynetevents}.tmp.$$"
	awk -F '\t' '
		$1 == "A1" {print; next}
		{
			gsub(/[[:cntrl:]]/, " ")
			if (length($0) > 8192) {bad=1; exit 1}
			if ($0 == "") next
			stamp = $0 ~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[[:space:]]/ ? substr($0,1,15) : "Unknown (v8)"
			printf "A1\t0\t%s\tstartup\tsuccess\tsystem\trestore\thistory\ttext\t%s\tImported v8 activity; original year unknown\tv8-%d\n", stamp, $0, NR
		}
		END {if (bad) exit 1}
	' "$skynetevents" > "$actionpublishtmp" || return 1
	if [ -s "$actionpublishtmp" ]; then Validate_Action_File "$actionpublishtmp" || return 1; fi
	if cmp -s "$actionpublishtmp" "$skynetevents"; then
		rm -f "$actionpublishtmp" || return 1
	else
		chmod 600 "$actionpublishtmp" && mv -f "$actionpublishtmp" "$skynetevents" || return 1
	fi
	actionpublishtmp=""
}

Prepare_V8_Upgrade() {
	Log info "Migrating Skynet Data From $upgradefrom To $localver"
	Migrate_V8_Action_History || return 1
	Migrate_V8_Rule_Registry || return 1
	Migrate_V8_Domain_Caches || return 1
	[ -z "$countrylist" ] || startupcountryrefresh="1"
	Build_V8_Base_Snapshot "$TMP_DIR/v8-base.ipset" || return 1
	Clean_V8_WebUI_Files || return 1
	rm -f "$skynetloc/webui/stats.js" "$skynetloc/webui/settings.js" || return 1
	if [ "$configlegacyexclusions" = "1" ]; then Log error -s "v8 Malware Exclusions Could Not Be Converted - Exclusions Reset"; fi
	if [ "$configlegacyports" = "1" ]; then Log error -s "Invalid v8 IoT Ports Detected - Default NTP Access Restored"; fi
	unset configlegacyexclusions configlegacyports
}

Write_Config() {
	# Pass values through the environment without AWK -v escape interpretation.
	unset "configtmp"
	configram="$TMP_DIR/config-write.$$"
	if configstamp=$(date +"%b %e %T") &&
	config_model="$model" config_localver="${upgradefrom:-$localver}" config_swaplocation="$swaplocation" \
	config_blacklist1count="$blacklist1count" config_blacklist2count="$blacklist2count" \
	config_customlisturl="$customlisturl" config_banmalwarelastupdated="$banmalwarelastupdated" \
	config_countrylist="$countrylist" config_excludelists="$excludelists" \
	config_autoupdate="$autoupdate" config_banmalwareupdate="$banmalwareupdate" config_forcebanmalwareupdate="$forcebanmalwareupdate" \
	config_banmalwarehour="${banmalwarehour:-auto}" \
	config_filtertraffic="$filtertraffic" config_unbanprivateip="$unbanprivateip" \
	config_banaiprotect="$banaiprotect" config_securemode="$securemode" config_cdnwhitelist="$cdnwhitelist" \
	config_iotblocked="$iotblocked" config_iotlogging="$iotlogging" config_iotports="$iotports" config_iotproto="$iotproto" \
	config_logmode="$logmode" config_loginvalid="$loginvalid" config_logfirewall="$logfirewall" config_logsize="$logsize" \
	config_extendedstats="$extendedstats" config_syslogmode="${syslogmode:-auto}" \
	config_syslogloc="$syslogloc" config_syslog1loc="$syslog1loc" config_lookupcountry="$lookupcountry" \
	config_displaywebui="$displaywebui" \
	awk -v stamp="$configstamp" '
		function section(title, keys, count, fields, i, key, value, j, char, output) {
			printf "%s## %s ##\n", title == "Installer" ? "" : "\n", title
			count = split(keys, fields, " ")
			for (i = 1; i <= count; i++) {
				key = fields[i]; value = ENVIRON["config_" key]; output = ""
				for (j = 1; j <= length(value); j++) {
					char = substr(value, j, 1)
					if (char == "\\" || char == "\"" || char == "$" || char == "`") output = output "\\" char
					else if (char == "\n") output = output " "
					else if (char != "\r") output = output char
				}
				printf "%s=\"%s\"\n", key, output
			}
		}
		BEGIN {
			print "################################################"
			print "## Generated By Skynet - Do Not Manually Edit ##"
			printf "%-45s %s\n\n", "## " stamp, "##"
			section("Installer", "model localver swaplocation")
			section("Counters / Lists", "blacklist1count blacklist2count customlisturl banmalwarelastupdated countrylist excludelists")
			section("Updates & Lists", "autoupdate banmalwareupdate banmalwarehour forcebanmalwareupdate")
			section("Protection", "filtertraffic unbanprivateip banaiprotect securemode cdnwhitelist")
			section("IoT Isolation", "iotblocked iotlogging iotports iotproto")
			section("Logging & Statistics", "logmode loginvalid logfirewall logsize extendedstats syslogmode syslogloc syslog1loc lookupcountry")
			section("Integration & Advanced", "displaywebui")
			print "\n################################################"
		}
	' > "$configram" && [ -s "$configram" ]; then
		# Keep the existing timestamp and avoid a persistent write for unchanged data.
		if [ ! -L "$skynetcfg" ] && [ -f "$skynetcfg" ] && awk '
			FILENAME == ARGV[1] {
				oldlines = FNR
				if (FNR != 3) previous[FNR] = $0
				next
			}
			{ newlines = FNR }
			FNR != 3 && (!(FNR in previous) || previous[FNR] != $0) { changed = 1; exit }
			END { exit changed || oldlines != newlines }
		' "$skynetcfg" "$configram"; then
			rm -f "$configram"
			unset "configtmp" "configram" "configstamp"
			return 0
		fi
		configtmp="${skynetcfg}.tmp.$$"
		if [ -e "$configtmp" ] || [ -L "$configtmp" ]; then
			rm -f "$configram"
			unset "configtmp" "configram" "configstamp"
			Log error "Failed To Stage Config - Existing File Retained"
			return 1
		fi
		if cp -f "$configram" "$configtmp" && mv -f "$configtmp" "$skynetcfg"; then
			rm -f "$configram"
			unset "configtmp" "configram" "configstamp"
			return 0
		fi
	fi
	rm -f "$configtmp" "$configram"
	unset "configtmp" "configram" "configstamp"
	Log error "Failed To Write Config - Existing File Retained"
	return 1
}

Run_WebUI_Command() {
	# The invoked command acquires the kernel-owned state lock. A concurrent
	# operation reports busy immediately; lock-file existence is never ownership.
	SKYNET_ACTION_ORIGIN="webui" SKYNET_ACTION_TRANSACTION="${webuirequestid:-}" SKYNET_WEBUI_REQUEST="${webuirequestid:-}" sh "$0" "$@"
}

Publish_WebUI_Result() {
	# A completed payload and a successful operation are separate requirements.
	Generate_WebUI_Settings || return 1
	case "$settingsresult" in
		success|warning:*|degraded|degraded:*) return 0 ;;
		validation) return 2 ;;
		*) return 1 ;;
	esac
}

Apply_WebUI_Stats() {
	nocfg="1"
	settingsresult="error"
	webuistatsoutput="$TMP_DIR/webui-stats-output.$$"
	# A rejected worker never publishes stats.js. Publish its result separately
	# so polling can finish without replacing the previous charts.
	if Run_WebUI_Command debug genstats "$@" > "$webuistatsoutput" 2>&1; then
		settingsresult="success"
		if grep -qxF '[i] Statistics Generated From Saved History' "$webuistatsoutput"; then settingsresult="warning:history"; fi
	elif grep -qE 'Lock File Detected|Lock file busy' "$webuistatsoutput"; then
		settingsresult="busy"
	fi
	rm -f "$webuistatsoutput"
	Publish_WebUI_Result
}

Apply_WebUI_Toggle() {
	if [ "$1" != "$2" ] || { [ "$3" = "logmode" ] && [ -f "$MAINTENANCE_WEBUI_PENDING" ]; }; then
		case "$1" in
			enabled) Run_WebUI_Command settings "$3" enable >/dev/null 2>&1 ;;
			disabled) Run_WebUI_Command settings "$3" disable >/dev/null 2>&1 ;;
		esac
	fi
}

Apply_WebUI_Settings() {
	# Validate the entire Merlin settings payload before invoking any command.
	# Commands are then applied in order and stop at the first failure; reloading
	# the generated payload makes the page reflect the values actually committed.
	settingsresult="success"
	if [ ! -f "$_am_settings_path" ]; then
		settingsresult="error"
	else
		webuiautoupdate="$(am_settings_get skynet_autoupdate)"
		webuifilter="$(am_settings_get skynet_filtertraffic)"
		webuimalware="$(am_settings_get skynet_banmalwareupdate)"
		webuimalwarehour="$(am_settings_get skynet_banmalwarehour)"
		[ -n "$webuimalwarehour" ] || webuimalwarehour="${banmalwarehour:-auto}"
		webuicustomlist="$(am_settings_get skynet_customlisturl)"
		webuiunbanprivate="$(am_settings_get skynet_unbanprivateip)"
		webuiaiprotect="$(am_settings_get skynet_banaiprotect)"
		webuisecuremode="$(am_settings_get skynet_securemode)"
		webuilogmode="$(am_settings_get skynet_logmode)"
		webuisyslogmode="$(am_settings_get skynet_syslogmode)"
		webuisyslog="$(am_settings_get skynet_syslogloc)"
		webuisyslog1="$(am_settings_get skynet_syslog1loc)"
		# Older open pages omit these controls; retain their saved values.
		[ -n "$webuilogmode" ] || webuilogmode="$logmode"
		[ -n "$webuisyslogmode" ] || webuisyslogmode="$syslogmode"
		[ -n "$webuisyslog" ] || webuisyslog="$syslogloc"
		[ -n "$webuisyslog1" ] || webuisyslog1="$syslog1loc"
		webuiloginvalid="$(am_settings_get skynet_loginvalid)"
		webuilogfirewall="$(am_settings_get skynet_logfirewall)"
		[ -n "$webuilogfirewall" ] || webuilogfirewall="$logfirewall"
		webuilogsize="$(am_settings_get skynet_logsize)"
		webuiextended="$(am_settings_get skynet_extendedstats)"
		webuicountry="$(am_settings_get skynet_lookupcountry)"
		webuicdn="$(am_settings_get skynet_cdnwhitelist)"

		case "$webuiautoupdate" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuifilter" in all|inbound|outbound) ;; *) settingsresult="error" ;; esac
		case "$webuimalware" in daily|weekly|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuimalwarehour" in auto|[0-9]|1[0-9]|2[0-3]) ;; *) settingsresult="error" ;; esac
		if [ -n "$webuicustomlist" ]; then
			Validate_WebUI_URL "$webuicustomlist" || settingsresult="error"
		fi
		case "$webuiunbanprivate" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuiaiprotect" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuisecuremode" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuilogmode" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuisyslogmode" in
			auto) ;;
			custom)
				Validate_Syslog_Path "$webuisyslog" && Validate_Syslog_Path "$webuisyslog1" \
					&& [ "$webuisyslog" != "$webuisyslog1" ] || settingsresult="error"
			;;
			*) settingsresult="error" ;;
		esac
		case "$webuiloginvalid" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuilogfirewall" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		webuilogsize="$(Normalize_Log_Size "$webuilogsize")" || settingsresult="error"
		case "$webuiextended" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuicountry" in enabled|disabled) ;; *) settingsresult="error" ;; esac
		case "$webuicdn" in enabled|disabled) ;; *) settingsresult="error" ;; esac
	fi

	if [ "$settingsresult" = "success" ]; then
		Apply_WebUI_Toggle "$webuiautoupdate" "$autoupdate" autoupdate || settingsresult="error"
		if [ "$settingsresult" = "success" ] && [ "$webuifilter" != "$filtertraffic" ]; then
			Run_WebUI_Command settings filter "$webuifilter" >/dev/null 2>&1 || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ] && { [ "$webuimalware" != "$banmalwareupdate" ] || [ "$webuimalwarehour" != "${banmalwarehour:-auto}" ]; }; then
			if [ "$webuimalware" = "disabled" ]; then webuimalware="disable"; fi
			Run_WebUI_Command settings banmalware "$webuimalware" "$webuimalwarehour" >/dev/null 2>&1 || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuiunbanprivate" "$unbanprivateip" unbanprivate || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuiaiprotect" "$banaiprotect" banaiprotect || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuisecuremode" "$securemode" securemode || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuiloginvalid" "$loginvalid" loginvalid || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuilogfirewall" "$logfirewall" logfirewall || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuilogmode" "$logmode" logmode || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ] && [ "$webuilogsize" != "$logsize" ]; then
			Run_WebUI_Command settings logsize "$webuilogsize" >/dev/null 2>&1 || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuiextended" "$extendedstats" extendedstats || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuicountry" "$lookupcountry" lookupcountry || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ]; then
			Apply_WebUI_Toggle "$webuicdn" "$cdnwhitelist" cdnwhitelist || settingsresult="error"
		fi
		if [ "$settingsresult" = "success" ] && [ "$webuicustomlist" != "$customlisturl" ]; then
			if [ -n "$webuicustomlist" ]; then
				Run_WebUI_Command banmalware "$webuicustomlist" >/dev/null 2>&1 || settingsresult="error"
			else
				Run_WebUI_Command banmalware reset >/dev/null 2>&1 || settingsresult="error"
			fi
		fi
	fi

	# Apply log source paths last so preceding commands archive from the saved sources.
	if [ "$settingsresult" = "success" ]; then
		if [ "$webuisyslogmode" = "auto" ]; then
			[ "$syslogmode" = "auto" ] || Run_WebUI_Command settings syslog auto >/dev/null 2>&1 || settingsresult="error"
		elif [ "$syslogmode" != "custom" ] || [ "$webuisyslog" != "$syslogloc" ] || [ "$webuisyslog1" != "$syslog1loc" ]; then
			Run_WebUI_Command settings syslog "$webuisyslog" "$webuisyslog1" >/dev/null 2>&1 || settingsresult="error"
		fi
	fi
	Load_Config || settingsresult="error"
	Publish_WebUI_Result
}

Apply_WebUI_Threat_Feeds() {
	# Feed selection and blacklist replacement are one CLI transaction. The WebUI
	# stages membership or exclusions and translates the worker result into compact
	# tokens consumed by the existing settings.js poller.
	settingsresult="error"
	webuifeedoutput="$TMP_DIR/webui-feed-output"
	if [ -f "$_am_settings_path" ]; then
		webuifeedaction="$(am_settings_get skynet_feed_action)"
		webuifeedvalues="$(am_settings_get skynet_feed_values)"
		webuiexclusions="$(am_settings_get skynet_excludelists)"
		# Explicit actions avoid replaying retained addon fields on Update Now.
		if [ -z "$webuifeedaction" ]; then
			if [ "$(am_settings_get skynet_feedchange)" = "1" ]; then webuifeedaction="selection"; else webuifeedaction="refresh"; fi
		fi
		case "$webuifeedaction" in
			refresh) set -- banmalware ;;
			selection)
				if [ -n "$webuiexclusions" ]; then set -- banmalware exclude "$webuiexclusions"
				else set -- banmalware exclude reset; fi
			;;
			add|remove)
				if [ "$webuifeedaction" = "add" ] && ! Validate_WebUI_URL "$webuifeedvalues"; then settingsresult="filter"
				elif [ -n "$webuifeedvalues" ]; then set -- banmalware "$webuifeedaction" "$webuifeedvalues"
				else settingsresult="filter"; fi
			;;
			template)
				if [ -n "$webuifeedvalues" ]; then
					if Validate_WebUI_URL "$webuifeedvalues"; then set -- banmalware "$webuifeedvalues"; else settingsresult="filter"; fi
				else set -- banmalware reset; fi
			;;
			*) settingsresult="filter" ;;
		esac
		if [ "$settingsresult" != "filter" ]; then
			Run_WebUI_Command "$@" > "$webuifeedoutput" 2>&1
			webuifeedstatus="$?"

			if [ "$webuifeedstatus" = "0" ]; then
				if awk -F '\t' '$3 == "enabled" && $4 == "cached" { found=1 } END { exit !found }' "${skynetloc}/lists/.sources" 2>/dev/null; then
					settingsresult="degraded"
				else
					settingsresult="success"
				fi
			elif [ "$webuifeedstatus" = "2" ]; then
				if [ "$webuifeedaction" = "template" ]; then settingsresult="filter"
				else settingsresult="validation"; fi
			elif grep -qE 'Lock File Detected|Lock file busy' "$webuifeedoutput"; then
				settingsresult="busy"
			elif grep -qF 'Failed To Download Malware Source Template' "$webuifeedoutput"; then
				settingsresult="template-download"
			elif grep -q 'No Valid Cached Copy For Malware Source' "$webuifeedoutput" 2>/dev/null; then
				webuifailedsource="$(sed -n 's~.*No Valid Cached Copy For Malware Source (\([^)]*\)).*~\1~p' "$webuifeedoutput" | tail -1)"
				case "$webuifailedsource" in ""|*[!A-Za-z0-9._-]*) settingsresult="error" ;; *) settingsresult="failed:$webuifailedsource" ;; esac
			elif grep -qE 'Failed To Process Filter List|No Valid Malware Sources|At Least One Malware Source|Stopping Banmalware' "$webuifeedoutput" 2>/dev/null; then
				settingsresult="filter"
			elif grep -qE 'Unable To (Build|Apply|Save|Publish).*Blacklist|Unable To Refresh AiProtect Bans|Unable To Publish Malware Source Status|Unable To Save Malware Cache Manifest' "$webuifeedoutput" 2>/dev/null; then
				settingsresult="apply"
			fi
		fi
	fi

	rm -f "$webuifeedoutput"
	Load_Config || settingsresult="error"
	Publish_WebUI_Result
}

Apply_WebUI_Countries() {
	# Country CLI updates are atomic. Preserve its specific failure reason in a
	# compact result token so JavaScript can present a useful message.
	settingsresult="error"
	if [ -f "$_am_settings_path" ]; then
		webuicountries="$(am_settings_get skynet_countrylist | awk '{$1=$1; print tolower($0)}')"
		webuicountryrefresh="$(am_settings_get skynet_countryrefresh)"
		webuicountrysorted="$(printf '%s\n' "$webuicountries" | tr ' ' '\n' | sort | awk 'NF {output = output (output == "" ? "" : " ") $1} END {print output}')"
		countrylistsorted="$(printf '%s\n' "$countrylist" | tr ' ' '\n' | sort | awk 'NF {output = output (output == "" ? "" : " ") $1} END {print output}')"

		if [ -z "$webuicountries" ] || printf '%s\n' "$webuicountries" | grep -qE '^([a-z][a-z])( [a-z][a-z])*$'; then
			if [ "$webuicountryrefresh" = "1" ] && [ "$webuicountrysorted" != "$countrylistsorted" ]; then
				settingsresult="validation"
			elif [ "$webuicountryrefresh" = "1" ] && [ -n "$countrylist" ]; then
				if webuicountryresult="$(Run_WebUI_Command ban country refresh 2>&1)"; then
					webuicachedcountries="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*Using Cached Country List (\([^)]*\)).*~\1~p' \
						| awk '{if (output != "") output = output ","; output = output $1} END {print output}')"
					if [ -n "$webuicachedcountries" ]; then settingsresult="degraded:${webuicachedcountries}"; else settingsresult="success"; fi
				else
					case "$webuicountryresult" in
						*"Failed To Download Country List"*) webuicountry="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*Failed To Download Country List (\([^)]*\)).*~\1~p' | tail -1)"; settingsresult="download:${webuicountry}" ;;
						*"No Valid IPv4 Ranges Found"*) webuicountry="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*No Valid IPv4 Ranges Found For (\([^)]*\)).*~\1~p' | tail -1)"; settingsresult="invalid:${webuicountry}" ;;
						*"Previous Bans Restored"*) settingsresult="restore" ;;
						*"Connection Error Detected"*) settingsresult="connection" ;;
					esac
				fi
			elif [ "$webuicountries" = "$countrylist" ]; then
				settingsresult="success"
			elif [ -n "$webuicountries" ]; then
				if webuicountryresult="$(Run_WebUI_Command ban country "$webuicountries" 2>&1)"; then
					webuicachedcountries="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*Using Cached Country List (\([^)]*\)).*~\1~p' \
						| awk '{if (output != "") output = output ","; output = output $1} END {print output}')"
					if [ -n "$webuicachedcountries" ]; then
						settingsresult="degraded:${webuicachedcountries}"
					else
						settingsresult="success"
					fi
				else
					case "$webuicountryresult" in
						*"Failed To Download Country List"*)
							webuicountry="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*Failed To Download Country List (\([^)]*\)).*~\1~p' | tail -1)"
							settingsresult="download:${webuicountry}"
						;;
						*"No Valid IPv4 Ranges Found"*)
							webuicountry="$(printf '%s\n' "$webuicountryresult" | sed -n 's~.*No Valid IPv4 Ranges Found For (\([^)]*\)).*~\1~p' | tail -1)"
							settingsresult="invalid:${webuicountry}"
						;;
						*"Previous Bans Restored"*) settingsresult="restore" ;;
						*"Connection Error Detected"*) settingsresult="connection" ;;
					esac
				fi
			else
				Run_WebUI_Command unban country >/dev/null 2>&1 && settingsresult="success"
			fi
		fi
	fi

	Load_Config || settingsresult="error"
	Publish_WebUI_Result
}

Set_WebUI_Rule_Result() {
	# Translate the public command result without exposing command output in the
	# generated payload. Specific tokens let the WebUI distinguish input, source,
	# ownership, persistence and live-apply failures.
	webuirulestatus="$1"
	webuiruleoutput="$2"
	case "$webuirulestatus" in
		0)
			settingsresult="success"; webuirulepersisted="1"
			if grep -qF "Existing Permanent Rule Retained" "$webuiruleoutput" 2>/dev/null; then settingsresult="warning:permanent"; fi
		;;
		2)
			if grep -qF "Already Owned By Another Rule" "$webuiruleoutput" 2>/dev/null; then
				settingsresult="conflict"
			else
				settingsresult="validation"
			fi
		;;
		*)
			if grep -qF "Lock File Detected" "$webuiruleoutput" 2>/dev/null; then
				settingsresult="busy"
			elif grep -qF "Unable To Resolve" "$webuiruleoutput" 2>/dev/null; then
				settingsresult="resolve"
			elif grep -qF "Failed To Download Or Apply" "$webuiruleoutput" 2>/dev/null; then
				settingsresult="source"
			elif grep -qE "Failed To (Save|Write)|Unable To Save" "$webuiruleoutput" 2>/dev/null; then
				settingsresult="save"
			else
				settingsresult="apply"
			fi
		;;
	esac
}

Queue_WebUI_Rule_Failure() {
	case "$settingsresult" in apply|save|resolve|source|error) ;; *) return 0 ;; esac
	# A nested public command may already have recorded this transaction.
	if [ -n "$webuirequestid" ] && awk -F '\t' -v transaction="$webuirequestid" \
		'$1 == "A1" && $5 == "failed" && $6 == "rules" && $12 == transaction {found = 1} END {exit !found}' \
		"$skynetevents" 2>/dev/null; then
		return 0
	fi
	webuifailureoperation="$webuiruleoperation"
	webuifailuretarget="$webuiruleaction"
	webuifailuretype="$webuirulemode"
	webuifailureentries="${webuiruleentries:-requested rules}"
	if [ "$webuiruleoperation" = "refresh" ]; then
		webuifailuretarget="all"
		webuifailuretype="logical"
		webuifailureentries="registered rules"
	elif [ "$webuiruleaction" = "unban" ]; then
		webuifailureoperation="remove"
		webuifailuretarget="ban"
	fi
	case "$webuifailureoperation" in add|remove|refresh) ;; *) webuifailureoperation="update" ;; esac
	case "$webuifailuretarget" in ""|*[!A-Za-z0-9_-]*) webuifailuretarget="rules" ;; esac
	case "$webuifailuretype" in ""|*[!A-Za-z0-9_-]*) webuifailuretype="request" ;; esac
	case "$settingsresult" in
		save) webuifailuredetail="Persistence failed" ;;
		resolve) webuifailuredetail="Domain resolution failed" ;;
		source) webuifailuredetail="Source retrieval failed" ;;
		apply) webuifailuredetail="Firewall update failed" ;;
		*) webuifailuredetail="Request failed" ;;
	esac
	Queue_Action failed rules "$webuifailureoperation" "$webuifailuretarget" "$webuifailuretype" \
		"$webuifailureentries" "$webuifailuredetail" || Log error -s "Failed To Queue Rule Failure"
}

Apply_WebUI_Rules() {
	settingsresult="error"
	webuiruleoperation="$(am_settings_get skynet_ruleoperation)"
	webuiruleaction="$(am_settings_get skynet_ruleaction)"
	webuirulemode="$(am_settings_get skynet_rulemode)"
	webuiruleentries="$(am_settings_get skynet_ruleentries)"
	webuirulecomment="$(am_settings_get skynet_rulecomment)"
	webuirulecomments="$(am_settings_get skynet_rulecomments)"
	webuirulecommentfile=""
	webuiruletimeout="$(am_settings_get skynet_ruletimeout)"
	webuiruleid="$(am_settings_get skynet_ruleid)"
	webuirulepersisted="0"
	webuiruleoutput=""
	settingsresult="ready"
	SKYNET_ACTION_ORIGIN="webui"
	SKYNET_ACTION_TRANSACTION="$webuirequestid"
	if ! Time_Is_Ready && { [ "$webuiruleoperation" = "refresh" ] \
		|| { [ "$webuiruleoperation" = "add" ] && [ "$webuiruleaction" != "unban" ]; }; }; then
		settingsresult="time"
		nocfg="1"
		Generate_WebUI_Settings
		return 1
	fi

	case "$webuiruleoperation:$webuiruleaction:$webuirulemode" in
		refresh:*:*)
			webuiruleoutput="$TMP_DIR/webui-rule-output.$$"
			Run_WebUI_Command rules refresh > "$webuiruleoutput" 2>&1
			webuirulestatus="$?"
			Set_WebUI_Rule_Result "$webuirulestatus" "$webuiruleoutput"
			if [ "$settingsresult" = "success" ] && awk -F '\t' -v transaction="$webuirequestid" '
				$1 == "A1" && $5 == "degraded" && $6 == "rules" && $7 == "refresh" && $12 == transaction {found = 1}
				END {exit !found}
			' "$skynetevents" 2>/dev/null; then
				settingsresult="degraded"
			fi
			rm -f "$webuiruleoutput"
		;;
		add:unban:ip)
			Check_Lock webui rules || return 1
			webuiruleentries="$(Normalize_List "$webuiruleentries")" || settingsresult="validation"
			if [ "$settingsresult" = "ready" ]; then
				for webuiruleentry in $webuiruleentries; do
					if ! printf '%s\n' "$webuiruleentry" | Is_IPRange; then
						settingsresult="validation"
						break
					fi
				done
			fi
			if [ "$settingsresult" = "ready" ]; then
				Apply_Registered_Address_Rules remove ban "$webuiruleentries" ""
				webuirulestatus="$?"
				if [ "$webuirulestatus" = "0" ]; then
					settingsresult="success"
					webuirulepersisted="1"
					webuirulecovered="0"
					for webuiruleentry in $webuiruleentries; do
						if printf '%s\n' "$webuiruleentry" | Is_IP; then webuiruleentrytype="ip"; else webuiruleentrytype="range"; fi
						Ban_Value_Is_Covered "$webuiruleentrytype" "$webuiruleentry" && webuirulecovered="1"
					done
					if [ "$webuirulecovered" = "1" ]; then settingsresult="warning:covered"; webuiruleresult="degraded"
					else webuiruleresult="success"; fi
					Queue_Action "$webuiruleresult" rules remove ban address "$webuiruleentries" "" \
						|| Log error -s "Failed To Queue Rule Action"
				elif [ "$webuirulestatus" = "2" ]; then settingsresult="stale"
				else settingsresult="apply"
				fi
			fi
		;;
		add:ban:ip|add:whitelist:ip)
			Check_Lock webui rules || return 1
			webuiruleentries="$(Normalize_List "$webuiruleentries")" || settingsresult="validation"
			Validate_IPSet_Comment "$webuirulecomment" 242 || settingsresult="validation"
			if [ -n "$webuirulecomments" ]; then
				# One-line tab-separated address/comment pairs fit Merlin custom settings;
				# comments reject tabs/newlines and are validated again during staging.
				webuirulecommentfile="$TMP_DIR/webui-rule-comments.$$"
				awk -F '\t' '
					NR != 1 || NF % 2 {invalid=1}
					{for (i=1; i<NF; i+=2) print $i "\t" $(i+1)}
					END {exit invalid ? 2 : 0}
				' > "$webuirulecommentfile" <<EOF || settingsresult="validation"
$webuirulecomments
EOF
			fi
			webuiruleexpires="0"
			if [ "$webuiruleaction" = "whitelist" ] && [ -n "$webuiruletimeout" ]; then settingsresult="validation"; fi
			if [ "$webuiruleaction" = "ban" ] && [ -n "$webuiruletimeout" ]; then
				case "$webuiruletimeout" in
					15m) webuiruleduration="900" ;;
					1h) webuiruleduration="3600" ;;
					6h) webuiruleduration="21600" ;;
					24h) webuiruleduration="86400" ;;
					7d) webuiruleduration="604800" ;;
					*) settingsresult="validation" ;;
				esac
				if [ "$settingsresult" = "ready" ] || [ "$settingsresult" = "error" ]; then
					if Time_Is_Ready; then webuiruleexpires="$(($(date +%s) + webuiruleduration))"; else settingsresult="time"; fi
				fi
			fi
			webuirulewarning="0"
			if [ "$settingsresult" = "ready" ]; then
				if ! Time_Is_Ready; then settingsresult="time"; fi
				for webuiruleentry in $webuiruleentries; do
					printf '%s\n' "$webuiruleentry" | Is_IPRange || { settingsresult="validation"; break; }
					if [ "$webuiruleaction" = "ban" ]; then
						webuirulewhitelisttest="${webuiruleentry%%/*}"
						IP_Is_Whitelisted "$webuirulewhitelisttest" && webuirulewarning="1"
					fi
				done
			fi
			if [ "$settingsresult" = "ready" ]; then
				Apply_Registered_Address_Rules add "$webuiruleaction" "$webuiruleentries" "$webuirulecomment" "$webuiruleexpires" "$webuirulecommentfile"
				webuirulestatus="$?"
			fi
			if [ "$settingsresult" = "ready" ] && [ "$webuirulestatus" = "0" ]; then
				webuirulepersisted="1"
				if [ "$webuiruleexpires" -gt "0" ] && [ "$rulestagepermanent" -gt "0" ]; then
					settingsresult="warning:permanent"
					webuiruleactionresult="degraded"
				elif [ "$webuirulewarning" = "1" ]; then
					settingsresult="warning:whitelist"
					webuiruleactionresult="degraded"
				else
					settingsresult="success"
					webuiruleactionresult="success"
				fi
				if [ -n "$webuirulecommentfile" ]; then webuiruledetail="Comments stored per rule"; else webuiruledetail="$webuirulecomment"; fi
				if [ "$webuiruleexpires" -gt "0" ]; then webuiruledetail="${webuiruledetail}${webuiruledetail:+; }Expires $(Format_Threat_Feed_Time "$webuiruleexpires")"; fi
				if [ "$rulestagechanged" -gt "0" ]; then
					Queue_Action "$webuiruleactionresult" rules add "$webuiruleaction" address "$webuiruleentries" "$webuiruledetail" \
						|| Log error -s "Failed To Queue Rule Action"
				fi
			elif [ "$settingsresult" = "ready" ]; then
				if [ "$webuirulestatus" = "2" ]; then settingsresult="validation"; else settingsresult="apply"; fi
			fi
		;;
		remove:*:id)
			Check_Lock webui rules || return 1
			if ! printf '%s\n' "$webuiruleid" | grep -qE '^r[0-9]+(-[0-9]+)?$'; then settingsresult="validation"; fi
			if [ "$settingsresult" = "ready" ]; then
				Remove_Registered_Rule_ID "$webuiruleid"
				case "$?" in 0) settingsresult="success"; webuirulepersisted="1" ;; 2) settingsresult="stale" ;; *) settingsresult="apply" ;; esac
				if [ "$settingsresult" = "success" ]; then
					webuiruleresult="success"
					if [ "$ruleremovetarget" = "ban" ] && { [ "$ruleremovetype" = "ip" ] || [ "$ruleremovetype" = "range" ]; } \
						&& Ban_Value_Is_Covered "$ruleremovetype" "$ruleremovevalue"; then
						settingsresult="warning:covered"
						webuiruleresult="degraded"
					fi
					Queue_Action "$webuiruleresult" rules remove "$ruleremovetarget" "$ruleremovetype" "$ruleremovevalue" "${ruleremovecomment#C}" \
						|| Log error -s "Failed To Queue Rule Action"
				fi
			fi
		;;
		add:ban:domain|add:whitelist:domain|add:unban:domain|add:ban:asn|add:whitelist:asn|add:unban:asn)
			webuiruleentries="$(Normalize_List "$webuiruleentries")" || settingsresult="validation"
			if [ -n "$webuiruletimeout" ] && [ "$webuiruleaction:$webuirulemode" != "ban:asn" ]; then settingsresult="validation"; fi
			if [ "$settingsresult" != "validation" ]; then
				# Values are validated by the public dispatcher before any live change.
				# shellcheck disable=SC2086
				set -- $webuiruleentries
				[ -z "$webuiruletimeout" ] || set -- "$@" timeout "$webuiruletimeout"
				webuiruleoutput="$TMP_DIR/webui-rule-output.$$"
				if [ "$webuiruleaction" = "ban" ]; then Run_WebUI_Command ban "$webuirulemode" "$@" > "$webuiruleoutput" 2>&1
				elif [ "$webuiruleaction" = "whitelist" ]; then Run_WebUI_Command whitelist "$webuirulemode" "$@" > "$webuiruleoutput" 2>&1
				else Run_WebUI_Command unban "$webuirulemode" "$@" > "$webuiruleoutput" 2>&1
				fi
				webuirulestatus="$?"
				Set_WebUI_Rule_Result "$webuirulestatus" "$webuiruleoutput"
				rm -f "$webuiruleoutput"
			fi
		;;
		remove:ban:domain|remove:whitelist:domain|remove:ban:asn|remove:whitelist:asn)
			webuiruleentries="$(Normalize_List "$webuiruleentries")" || settingsresult="validation"
			if [ "$settingsresult" != "validation" ]; then
				# shellcheck disable=SC2086
				set -- $webuiruleentries
				webuiruleoutput="$TMP_DIR/webui-rule-output.$$"
				case "$webuiruleaction:$webuirulemode" in
					ban:domain) Run_WebUI_Command unban domain "$@" > "$webuiruleoutput" 2>&1 ;;
					ban:asn) Run_WebUI_Command unban asn "$@" > "$webuiruleoutput" 2>&1 ;;
					whitelist:domain) Run_WebUI_Command whitelist remove domain "$@" > "$webuiruleoutput" 2>&1 ;;
					whitelist:asn) Run_WebUI_Command whitelist remove asn "$@" > "$webuiruleoutput" 2>&1 ;;
				esac
				webuirulestatus="$?"
				Set_WebUI_Rule_Result "$webuirulestatus" "$webuiruleoutput"
				rm -f "$webuiruleoutput"
			fi
		;;
		*) settingsresult="validation" ;;
	esac

	case "$settingsresult" in success|warning:whitelist|warning:permanent|warning:covered) ;; *) Discard_Actions ;; esac
	if [ "$settingsresult" = "success" ] && [ "$webuirulepersisted" = "1" ]; then
		Load_Config || settingsresult="error"
		nocfg="1"
	fi
	[ -z "$webuiruleoutput" ] || rm -f "$webuiruleoutput"
	nocfg="1"
	Load_Config || settingsresult="error"
	Queue_WebUI_Rule_Failure
	case "$settingsresult" in
		success|warning:whitelist|warning:permanent|warning:covered|degraded) Record_Actions ;;
		apply|save|resolve|source|error) Publish_Failed_Actions || Log error -s "Failed To Record Rule Failure" ;;
	esac
	Publish_WebUI_Result
}

Replace_IOT_Entries() {
	# Build the complete IoT set beside the live set, then swap it into service.
	# The live set is never flushed while a replacement is still being prepared.
	iotreplacelist="$1"
	iotreplacetmp="Skynet-IOT-Tmp"
	cleanupipsets="${cleanupipsets}${cleanupipsets:+ }${iotreplacetmp}"
	iotreplacefile="$TMP_DIR/iot-replace.$$"
	true > "$iotreplacefile" || return 1
	for iotreplaceentry in $iotreplacelist; do
		printf 'add %s %s comment "IOTBan: %s"\n' "$iotreplacetmp" "$iotreplaceentry" "$(date +"%b %e %T")" >> "$iotreplacefile" \
			|| { rm -f "$iotreplacefile"; return 1; }
	done
	Destroy_IPSets "$iotreplacetmp"
	iotreplacecount="$(wc -l < "$iotreplacefile")" || return 1
	if ! Create_Sized_IPSet "$iotreplacetmp" Skynet-IOT "$iotreplacecount" \
		|| { [ -s "$iotreplacefile" ] && ! ipset restore < "$iotreplacefile"; }; then
		Destroy_IPSets "$iotreplacetmp"
		rm -f "$iotreplacefile"
		return 1
	fi
	trap '' INT TERM
	if ipset swap "$iotreplacetmp" Skynet-IOT; then
		Destroy_IPSets "$iotreplacetmp"
		Set_Cleanup_Traps
		rm -f "$iotreplacefile"
		return 0
	fi
	Destroy_IPSets "$iotreplacetmp"
	Set_Cleanup_Traps
	rm -f "$iotreplacefile"
	return 1
}

Restore_WebUI_IOT() {
	# Recover each component independently. Never save a failed live recovery
	# over the last good offline policy, or discard the snapshots it still needs.
	trap '' INT TERM
	iotwebactive="0"
	iotwebrollback="0"
	iotports="$iotweboldports"
	iotproto="$iotweboldproto"
	iotblocked="$iotweboldblocked"
	iotlogging="$iotweboldlogging"
	if Acquire_Firewall_Lock; then
		Unload_LogIPTables || iotwebrollback="1"
		Unload_IOT_Rules 2>/dev/null || iotwebrollback="1"
		Restore_IPSet_Snapshot Skynet-IOT "$iotwebsnapshot" || iotwebrollback="1"
		Load_IOT_Rules || iotwebrollback="1"
		Load_LogIPTables || iotwebrollback="1"
		Release_Firewall_Lock
	else
		iotwebrollback="1"
	fi
	for iotwebfile in saved config; do
		case "$iotwebfile" in saved) iotwebtarget="$skynetipset" ;; config) iotwebtarget="$skynetcfg" ;; esac
		if ! cmp -s "$iotwebdir/$iotwebfile" "$iotwebtarget"; then
			iotwebrestore="${iotwebtarget}.iot-restore.$$"
			if ! cp -p "$iotwebdir/$iotwebfile" "$iotwebrestore" \
				|| ! mv -f "$iotwebrestore" "$iotwebtarget"; then iotwebrollback="1"; fi
			rm -f "$iotwebrestore"
		fi
	done
	if [ "$iotwebpending" = "1" ]; then Mark_Durable_State_Pending || iotwebrollback="1"; fi
	if [ "$iotwebrollback" != "0" ]; then
		iotwebpreserve="1"
		Log error -s "Failed To Fully Restore IoT Configuration - Recovery Files Retained ($iotwebdir)"
		return 1
	fi
	rm -rf "$iotwebdir"
}

Apply_WebUI_IOT() {
	# Validate every field before unloading live rules. Once validation passes,
	# retain both the IPSet and scalar settings needed for full rollback.
	settingsresult="error"
	if [ "${iotwebpreserve:-0}" = "1" ]; then
		Log error -s "IoT Recovery Requires Inspection Before Another Update ($iotwebdir)"
		Generate_WebUI_Settings
		return 1
	fi
	webuiiotentries="$(am_settings_get skynet_iotentries)"
	webuiiotports="$(am_settings_get skynet_iotports)"
	webuiiotproto="$(am_settings_get skynet_iotproto)"
	webuiiotblocked="$(am_settings_get skynet_iotblocked)"
	webuiiotlogging="$(am_settings_get skynet_iotlogging)"

	if [ -n "$webuiiotentries" ]; then
		webuiiotentries="$(Normalize_List "$webuiiotentries")" || { settingsresult="validation"; Generate_WebUI_Settings; return 2; }
		for webuiiotentry in $webuiiotentries; do
			printf '%s\n' "$webuiiotentry" | Is_IPRange || { settingsresult="validation"; Generate_WebUI_Settings; return 2; }
		done
		if ! webuiiotentries="$(List_To_Lines "$webuiiotentries" | Normalize_IPSet_Entries any)" \
			|| ! webuiiotentries="$(Normalize_List "$webuiiotentries")"; then
			settingsresult="validation"; Generate_WebUI_Settings; return 2
		fi
	fi
	if [ "$webuiiotports" != "none" ] && [ -n "$webuiiotports" ]; then
		webuiiotports="$(Normalize_List "$webuiiotports")" || { settingsresult="validation"; Generate_WebUI_Settings; return 2; }
		webuiiotportcount="0"
		for webuiiotport in $webuiiotports; do
			printf '%s\n' "$webuiiotport" | Is_Port || { settingsresult="validation"; Generate_WebUI_Settings; return 2; }
			webuiiotportcount=$((webuiiotportcount + 1))
		done
		[ "$webuiiotportcount" -le "15" ] || { settingsresult="validation"; Generate_WebUI_Settings; return 2; }
	fi
	case "$webuiiotproto" in udp|tcp|all) ;; *) settingsresult="validation"; Generate_WebUI_Settings; return 2 ;; esac
	# The empty policy is always the canonical UDP NTP default. Normalizing here
	# also protects requests submitted by an older cached WebUI.
	[ -n "$webuiiotports" ] || webuiiotproto="udp"
	case "$webuiiotblocked:$webuiiotlogging" in
		enabled:enabled|enabled:disabled|disabled:enabled|disabled:disabled) ;;
		*) settingsresult="validation"; Generate_WebUI_Settings; return 2 ;;
	esac

	iotwebdir="$TMP_DIR/iot-webui.$$"
	mkdir -m 700 "$iotwebdir" || { Generate_WebUI_Settings; return 1; }
	iotwebsnapshot="$iotwebdir/live"
	if ! ipset save Skynet-IOT > "$iotwebsnapshot" 2>/dev/null \
		|| ! cp -p "$skynetipset" "$iotwebdir/saved" || ! cp -p "$skynetcfg" "$iotwebdir/config"; then
		rm -rf "$iotwebdir"
		Generate_WebUI_Settings
		return 1
	fi
	iotwebpending="0"
	[ ! -f "$DURABLE_PENDING" ] || iotwebpending="1"
	iotweboldports="$iotports"
	iotweboldproto="$iotproto"
	iotweboldblocked="$iotblocked"
	iotweboldlogging="$iotlogging"
	iotwebflowentries=""
	if [ "$webuiiotblocked" = "enabled" ]; then
		if [ "$iotweboldblocked" != "enabled" ] || [ "$iotweboldports:$iotweboldproto" != "$webuiiotports:$webuiiotproto" ]; then
			iotwebflowentries="$webuiiotentries"
		else
			iotwebflowentries="$(awk -v entries="$webuiiotentries" '
				$1 == "add" {old[$3]=1}
				END {n=split(entries, entry, " "); for (i=1; i<=n; i++) if (!(entry[i] in old)) print entry[i]}
			' "$iotwebsnapshot")" || { rm -rf "$iotwebdir"; Generate_WebUI_Settings; return 1; }
		fi
	fi
	Acquire_Firewall_Lock || { rm -rf "$iotwebdir"; Generate_WebUI_Settings; return 1; }
	iotwebactive="1"
	iotwebstatus="0"
	if ! Unload_LogIPTables || ! Unload_IOT_Rules || ! Replace_IOT_Entries "$webuiiotentries"; then
		iotwebstatus="1"
	else
		iotports="$webuiiotports"
		iotproto="$webuiiotproto"
		iotblocked="$webuiiotblocked"
		iotlogging="$webuiiotlogging"
		if ! Load_IOT_Rules || ! Load_LogIPTables || ! Check_Applied_Firewall_Rules \
			|| ! Revalidate_IOT_Connections "$iotwebflowentries"; then iotwebstatus="1"; fi
	fi
	Release_Firewall_Lock
	if [ "$iotwebstatus" = "0" ]; then
		# Once config commits, a signal must not roll back the committed policy.
		trap '' INT TERM
		if ! Save_IPSets || ! Write_Config; then iotwebstatus="1"; fi
	fi
	if [ "$iotwebstatus" != "0" ]; then
		Restore_WebUI_IOT || Log error -s "IoT Recovery Requires Inspection"
		Set_Cleanup_Traps
		settingsresult="apply"
		Generate_WebUI_Settings
		return 1
	fi
	iotwebactive="0"
	nocfg="1"
	Set_Cleanup_Traps
	rm -rf "$iotwebdir"
	settingsresult="success"
	Queue_Action success iot update isolation "configuration" \
		"${webuiiotentries:-no devices}" "Blocking $webuiiotblocked; logging $webuiiotlogging; ports ${webuiiotports:-UDP/123}; protocol $webuiiotproto" \
		|| Log error -s "Failed To Queue IoT Action"
	Record_Actions
	Publish_WebUI_Result
}

######################
#- Country Sources And Policy -#

Normalize_Country_Zone() {
	# Country files must contain complete public IPv4 CIDRs. Rejecting the whole
	# payload prevents a truncated or changed provider response being applied.
	awk '
		function ipv4(a, b, c, d) { return (((a * 256) + b) * 256 + c) * 256 + d }
		function reserve(start, end) { blocked_start[++blocked_count] = start; blocked_end[blocked_count] = end }
		BEGIN {
			reserve(ipv4(0,0,0,0), ipv4(0,255,255,255))
			reserve(ipv4(10,0,0,0), ipv4(10,255,255,255))
			reserve(ipv4(100,64,0,0), ipv4(100,127,255,255))
			reserve(ipv4(127,0,0,0), ipv4(127,255,255,255))
			reserve(ipv4(169,254,0,0), ipv4(169,254,255,255))
			reserve(ipv4(172,16,0,0), ipv4(172,31,255,255))
			reserve(ipv4(192,0,0,0), ipv4(192,0,0,255))
			reserve(ipv4(192,0,2,0), ipv4(192,0,2,255))
			reserve(ipv4(192,168,0,0), ipv4(192,168,255,255))
			reserve(ipv4(198,18,0,0), ipv4(198,19,255,255))
			reserve(ipv4(198,51,100,0), ipv4(198,51,100,255))
			reserve(ipv4(203,0,113,0), ipv4(203,0,113,255))
			reserve(ipv4(224,0,0,0), ipv4(255,255,255,255))
		}
		function normalize(value, count, prefix, i, block, start, end, first, second, third, fourth) {
			count = split(value, part, "/")
			if (count != 2 || part[2] !~ /^[0-9]+$/ || part[2] < 1 || part[2] > 32) return ""
			if (split(part[1], octet, ".") != 4) return ""
			for (i = 1; i <= 4; i++)
				if (octet[i] !~ /^[0-9]+$/ || octet[i] < 0 || octet[i] > 255) return ""
			prefix = part[2] + 0
			block = 2 ^ (32 - prefix)
			start = int(ipv4(octet[1], octet[2], octet[3], octet[4]) / block) * block
			end = start + block - 1
			for (i = 1; i <= blocked_count; i++)
				if (start <= blocked_end[i] && end >= blocked_start[i]) return ""
			first = int(start / 16777216); start -= first * 16777216
			second = int(start / 65536); start -= second * 65536
			third = int(start / 256); fourth = start - third * 256
			return sprintf("%d.%d.%d.%d/%d", first, second, third, fourth, prefix)
		}
		{
			sub(/\r$/, "")
			if ($0 == "" || $0 ~ /^#/) next
			value = normalize($1)
			if (NF != 1 || value == "") invalid = 1
			else if (!seen[value]++) { print value; entries++ }
		}
		END { if (invalid || entries == 0) exit 1 }
	' "$1" > "$2"
}

Fetch_Country_Zone() {
	countryfetchcode="$1"
	countryfetchurl="https://www.ipdeny.com/ipblocks/data/aggregated/${countryfetchcode}-aggregated.zone"
	countryfetchcache="${countrycachedir}/${countryfetchcode}.zone"
	countryfetchraw="$TMP_DIR/country.${countryfetchcode}.raw"
	countryfetchzone="$TMP_DIR/country.${countryfetchcode}.zone"
	countryfetchresult="$TMP_DIR/country.${countryfetchcode}.result"
	countryfetchvalidation="$TMP_DIR/country.${countryfetchcode}.valid"
	countryfetchnow="$(date +%s)"
	countryfetchvalid="0"
	countryfetcholdsuccess="0"
	countryfetcholdhash=""
	countryfetcholdchanged="0"
	rm -f "$countryfetchraw" "$countryfetchzone" "$countryfetchresult" "$countryfetchvalidation"
	if [ -s "$countryfetchcache" ] && [ -s "$countrycachemanifest" ] \
		&& awk -F '\t' -v code="$countryfetchcode" -v url="$countryfetchurl" \
			'$1 == code && $2 == url {found=1} END {exit !found}' "$countrycachemanifest" \
		&& Normalize_Country_Zone "$countryfetchcache" "$countryfetchvalidation"; then
		countryfetchold="$(awk -F '\t' -v code="$countryfetchcode" -v url="$countryfetchurl" \
			'$1 == code && $2 == url {print $6 "~" $7 "~" $8; exit}' "$countrycachemanifest")"
		IFS='~' read -r countryfetcholdsuccess countryfetcholdhash countryfetcholdchanged <<EOF
$countryfetchold
EOF
		countryfetchentries="$(wc -l < "$countryfetchvalidation")"
		countryfetchhash="$(SHA256_Hash "$countryfetchvalidation" 2>/dev/null)"
		case "$countryfetcholdsuccess" in ""|*[!0-9]*) countryfetcholdsuccess="$(date -r "$countryfetchcache" +%s 2>/dev/null)" ;; esac
		case "$countryfetcholdsuccess" in ""|*[!0-9]*) countryfetcholdsuccess="$countryfetchnow" ;; esac
		case "$countryfetcholdchanged" in ""|*[!0-9]*) countryfetcholdchanged="$countryfetcholdsuccess" ;; esac
		countryfetchvalid="1"
		countryfetchhttp="$(Curl_Fetch -z "$countryfetchcache" -o "$countryfetchraw" -w '%{http_code}' "$countryfetchurl")"
		countryfetchstatus="$?"
	else
		countryfetchhttp="$(Curl_Fetch -o "$countryfetchraw" -w '%{http_code}' "$countryfetchurl")"
		countryfetchstatus="$?"
	fi
	if [ "$countryfetchstatus" = "0" ] && [ "$countryfetchhttp" = "304" ] && [ "$countryfetchvalid" = "1" ]; then
		printf 'current\t%s\t%s\t%s\t%s\t%s\tok\n' "$countryfetchentries" "$countryfetchnow" "$countryfetchnow" "$countryfetchhash" "$countryfetcholdchanged" > "$countryfetchresult"
	elif [ "$countryfetchstatus" = "0" ] && [ -s "$countryfetchraw" ]; then
		if Normalize_Country_Zone "$countryfetchraw" "$countryfetchzone"; then
			countryfetchentries="$(wc -l < "$countryfetchzone")"
			countryfetchhash="$(SHA256_Hash "$countryfetchzone" 2>/dev/null)"
			if [ -n "$countryfetcholdhash" ] && [ "$countryfetcholdhash" = "$countryfetchhash" ]; then
				countryfetchchanged="$countryfetcholdchanged"
			else
				countryfetchchanged="$countryfetchnow"
			fi
			printf 'current\t%s\t%s\t%s\t%s\t%s\tok\n' "$countryfetchentries" "$countryfetchnow" "$countryfetchnow" "$countryfetchhash" "$countryfetchchanged" > "$countryfetchresult"
		else
			rm -f "$countryfetchzone"
			if [ "$countryfetchvalid" = "1" ]; then
				printf 'cached\t%s\t%s\t%s\t%s\t%s\tinvalid\n' "$countryfetchentries" "$countryfetchnow" "$countryfetcholdsuccess" "$countryfetchhash" "$countryfetcholdchanged" > "$countryfetchresult"
			else
				printf 'failed\t0\t%s\t0\t-\t0\tinvalid\n' "$countryfetchnow" > "$countryfetchresult"
			fi
		fi
	elif [ "$countryfetchvalid" = "1" ]; then
		printf 'cached\t%s\t%s\t%s\t%s\t%s\tdownload\n' "$countryfetchentries" "$countryfetchnow" "$countryfetcholdsuccess" "$countryfetchhash" "$countryfetcholdchanged" > "$countryfetchresult"
	else
		printf 'failed\t0\t%s\t0\t-\t0\tdownload\n' "$countryfetchnow" > "$countryfetchresult"
	fi
	rm -f "$countryfetchraw" "$countryfetchvalidation"
}

Build_Country_Update() {
	countryrequested="$1"
	Whitelist_Shared || return 1
	countrycachedir="${skynetloc}/lists/countries"
	countrycachemanifest="${countrycachedir}/.manifest"
	countrytmp="$TMP_DIR/country.restore.$$"
	countrydegraded=""
	mkdir -p "$countrycachedir" || return 1
	true > "$countrytmp" || return 1
	Start_Background_Jobs
	countryfetchstarted="0"
	for country in $countryrequested; do
		# IPdeny recommends 0.5-1 second between requests, even below its
		# five-connection limit. Avoid launching a burst after reinstalling.
		[ "$countryfetchstarted" = "0" ] || sleep 1
		Fetch_Country_Zone "$country" &
		countryfetchstarted="1"
		Wait_Background_Job_Slot 4
	done
	Wait_Background_Jobs
	for country in $countryrequested; do
		countryresultfile="$TMP_DIR/country.${country}.result"
		countryresult="failed"
		countryresultreason="download"
		[ -s "$countryresultfile" ] && IFS="$(printf '\t')" read -r countryresult _countryentries _countrychecked _countrysuccess _countryhash _countrychanged countryresultreason < "$countryresultfile"
		case "$countryresult" in
			current)
				if [ -s "$TMP_DIR/country.${country}.zone" ]; then countrysource="$TMP_DIR/country.${country}.zone"; else countrysource="${countrycachedir}/${country}.zone"; fi
			;;
			cached)
				countrysource="${countrycachedir}/${country}.zone"
				countrydegraded="${countrydegraded}${countrydegraded:+ }${country}"
				echo "[!] Using Cached Country List (${country})"
			;;
			*)
				if [ "$countryresultreason" = "invalid" ]; then echo "[*] No Valid IPv4 Ranges Found For (${country})"; else echo "[*] Failed To Download Country List (${country})"; fi
				return 1
			;;
		esac
		awk -v code="$country" '{printf "add Skynet-BlockedRanges %s comment \"Country: %s\"\n", $1, code}' "$countrysource" >> "$countrytmp" || return 1
	done
	[ -s "$countrytmp" ]
}

Begin_Country_Policy() {
	countrypolicydir="$TMP_DIR/country-policy.$$"
	countrypolicyoldlist="$countrylist"
	countrycachedir="${skynetloc}/lists/countries"
	countrycachemanifest="$countrycachedir/.manifest"
	mkdir -m 700 "$countrypolicydir" || return 1
	if ! ipset save Skynet-BlockedRanges > "$countrypolicydir/live" \
		|| ! cp -p "$skynetipset" "$countrypolicydir/saved" \
		|| ! cp -p "$skynetcfg" "$countrypolicydir/config" \
		|| ! mkdir "$countrypolicydir/cache"; then
		rm -rf "$countrypolicydir"; return 1
	fi
	for countrypolicyfile in "$countrycachemanifest" "$countrycachedir"/*.zone; do
		[ -f "$countrypolicyfile" ] || continue
		cp -p "$countrypolicyfile" "$countrypolicydir/cache/" || { rm -rf "$countrypolicydir"; return 1; }
	done
	countrypolicypending="0"
	[ ! -f "$DURABLE_PENDING" ] || countrypolicypending="1"
	countrypolicyactive="1"
}

Restore_Country_File() {
	cmp -s "$1" "$2" && return 0
	countryrestoretmp="${2}.country-restore.$$"
	if cp -p "$1" "$countryrestoretmp" && mv -f "$countryrestoretmp" "$2"; then return 0; fi
	rm -f "$countryrestoretmp"
	return 1
}

Restore_Country_Policy() {
	# Offline policy and config must recover even when the live set cannot.
	# Restore cache bytes too: publication can fail after replacing some zones.
	trap '' INT TERM
	countrypolicyactive="0"
	countrypolicyrollback="0"
	countrylist="$countrypolicyoldlist"
	nocfg="1"
	Restore_IPSet_Snapshot Skynet-BlockedRanges "$countrypolicydir/live" || countrypolicyrollback="1"
	Restore_Country_File "$countrypolicydir/saved" "$skynetipset" || countrypolicyrollback="1"
	Restore_Country_File "$countrypolicydir/config" "$skynetcfg" || countrypolicyrollback="1"
	for countrypolicyfile in "$countrypolicydir/cache"/*.zone "$countrypolicydir/cache/.manifest"; do
		[ -f "$countrypolicyfile" ] || continue
		mkdir -p "$countrycachedir" \
			&& Restore_Country_File "$countrypolicyfile" "$countrycachedir/${countrypolicyfile##*/}" || countrypolicyrollback="1"
	done
	if [ ! -f "$countrypolicydir/cache/.manifest" ]; then
		rm -f "$countrycachemanifest" || countrypolicyrollback="1"
	fi
	# Unreferenced new zones are harmless; the next successful cache publication
	# removes them. Never discard old bindings merely to clean up an orphan.
	if [ "$countrypolicypending" = "1" ]; then Mark_Durable_State_Pending || countrypolicyrollback="1"; fi
	if [ "$countrypolicyrollback" != "0" ]; then
		countrypolicypreserve="1"
		Log error -s "Failed To Restore Country State - Recovery Snapshots Retained ($countrypolicydir)"
		return 1
	fi
	rm -rf "$countrypolicydir"
}

Commit_Country_Policy() {
	# Defer signals across publication so a completed change is not rolled back.
	trap '' INT TERM
	if ! Update_Block_Counts strict || ! Save_IPSets || ! Write_Config || ! Publish_Country_Cache "$countrylist"; then
		Restore_Country_Policy || Log error -s "Country Recovery Requires Inspection"
		Set_Cleanup_Traps
		return 1
	fi
	countrypolicyactive="0"
	nocfg="1"
	Set_Cleanup_Traps
	rm -rf "$countrypolicydir" || return 1
	Load_Cron countries || Log error -s "Failed To Update Country Refresh Schedule"
	return 0
}

Publish_Country_Cache() {
	countrypublishlist="$1"
	countrycachedir="${countrycachedir:-${skynetloc}/lists/countries}"
	countrycachemanifest="${countrycachemanifest:-${countrycachedir}/.manifest}"
	countrymanifesttmp="${countrycachemanifest}.tmp.$$"
	mkdir -p "$countrycachedir" || return 1
	true > "$countrymanifesttmp" || return 1
	for country in $countrypublishlist; do
		countryresult="failed"
		countryentries="0"
		countrychecked="0"
		countrysuccess="0"
		countryhash="-"
		countrychanged="0"
		if [ ! -s "$TMP_DIR/country.${country}.result" ] \
			|| ! IFS="$(printf '\t')" read -r countryresult countryentries countrychecked countrysuccess countryhash countrychanged _countryreason < "$TMP_DIR/country.${country}.result"; then
			rm -f "$countrymanifesttmp"
			return 1
		fi
		case "$countryresult" in
			current)
				if [ -s "$TMP_DIR/country.${country}.zone" ]; then
					mv -f "$TMP_DIR/country.${country}.zone" "${countrycachedir}/${country}.zone" \
						|| { rm -f "$countrymanifesttmp"; return 1; }
				fi
			;;
			cached) ;;
			*) rm -f "$countrymanifesttmp"; return 1 ;;
		esac
		[ -s "${countrycachedir}/${country}.zone" ] || { rm -f "$countrymanifesttmp"; return 1; }
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$country" "https://www.ipdeny.com/ipblocks/data/aggregated/${country}-aggregated.zone" "$countryresult" "$countryentries" "$countrychecked" "$countrysuccess" "$countryhash" "$countrychanged" >> "$countrymanifesttmp" \
			|| { rm -f "$countrymanifesttmp"; return 1; }
	done
	# Publish ownership before deleting obsolete files. If the atomic manifest move
	# fails, the previous mapping remains valid and any new file is merely orphaned.
	if ! mv -f "$countrymanifesttmp" "$countrycachemanifest"; then
		rm -f "$countrymanifesttmp"
		return 1
	fi
	for countrycachefile in "$countrycachedir"/*.zone; do
		[ -f "$countrycachefile" ] || continue
		countrycachecode="$(basename "$countrycachefile" .zone)"
		case " $countrypublishlist " in
			*" $countrycachecode "*) ;;
			*) rm -f "$countrycachefile" ;;
		esac
		done
	rm -f "$TMP_DIR"/country.*.raw "$TMP_DIR"/country.*.zone "$TMP_DIR"/country.*.result
}

Publish_Country_Refresh_Failure() {
	# A failed refresh cannot change live bans, but its health row must record that
	# the selected source no longer has a usable cache.
	countryfailedlist="$1"
	countrycachedir="${skynetloc}/lists/countries"
	countrycachemanifest="${countrycachedir}/.manifest"
	countryfailedtmp="${countrycachemanifest}.tmp.$$"
	mkdir -p "$countrycachedir" || return 1
	true > "$countryfailedtmp" || return 1
	for country in $countryfailedlist; do
		countryfailedurl="https://www.ipdeny.com/ipblocks/data/aggregated/${country}-aggregated.zone"
		countryoldrow="$(awk -F '\t' -v code="$country" '$1 == code {print; exit}' "$countrycachemanifest" 2>/dev/null)"
		countryoldsuccess="0"
		countryoldhash="-"
		countryoldchanged="0"
		if [ -n "$countryoldrow" ]; then
			IFS="$(printf '\t')" read -r _countryoldcode _countryoldurl _countryoldstate _countryoldentries _countryoldchecked countryoldsuccess countryoldhash countryoldchanged <<EOF
$countryoldrow
EOF
		fi
		countryresultfile="$TMP_DIR/country.${country}.result"
		countryresultstate=""
		if [ -s "$countryresultfile" ]; then
			IFS="$(printf '\t')" read -r countryresultstate _countryresultentries countryresultchecked _countryresultsuccess _countryresulthash _countryresultchanged _countryresultreason < "$countryresultfile"
		fi
		if [ "$countryresultstate" = "failed" ]; then
			printf '%s\t%s\tfailed\t0\t%s\t%s\t%s\t%s\n' "$country" "$countryfailedurl" "${countryresultchecked:-0}" "$countryoldsuccess" "$countryoldhash" "$countryoldchanged" >> "$countryfailedtmp" || return 1
		elif [ -n "$countryoldrow" ]; then
			printf '%s\n' "$countryoldrow" >> "$countryfailedtmp" || return 1
		else
			printf '%s\t%s\tfailed\t0\t0\t0\t-\t0\n' "$country" "$countryfailedurl" >> "$countryfailedtmp" || return 1
		fi
	done
	mv -f "$countryfailedtmp" "$countrycachemanifest"
}

Print_Country_Status() {
	countrystatusmanifest="${skynetloc}/lists/countries/.manifest"
	echo "[i] Selected Countries: ${countrylist:-None}"
	if [ ! -s "$countrystatusmanifest" ] || ! awk -F '\t' 'NF >= 8 { found = 1 } END { exit !found }' "$countrystatusmanifest"; then
		echo "[i] Country source details will be available after the next refresh"
		return 0
	fi
	echo
	printf '%-8s | %-10s | %-10s | %-22s | %s\n' "Country" "Ranges" "State" "Last Success" "Source"
	printf '%-8s-+-%-10s-+-%-10s-+-%-22s-+-%s\n' "--------" "----------" "----------" "----------------------" "------"
	while IFS="$(printf '\t')" read -r countrycode countryurl countrystate countryentries _countrychecked countrysuccess _countryhash _countrychanged; do
		case "$countrystate" in current|cached|failed) ;; *) continue ;; esac
		case "$countryentries" in ""|*[!0-9]*) countryentries="0" ;; esac
		countrylast="$(Format_Threat_Feed_Time "$countrysuccess")"
		printf '%-8s | %-10s | %-10s | %-22s | %s\n' "$(printf '%s' "$countrycode" | awk '{print toupper($0)}')" "$countryentries" "$countrystate" "$countrylast" "$countryurl"
	done < "$countrystatusmanifest"
}

#- Command Handlers -#
######################

Print_Rule_Status() {
	Validate_Rule_Registry "$skynetrules" || { echo "[*] Rule Registry Is Unavailable Or Invalid"; return 1; }
	rulestatuscounts="$(awk -F '\t' '
		$1 == "R2" && $7 == "enabled" {
			total++
			if ($4 == "domain") domains++
			else if ($4 == "asn") asns++
			else addresses++
		}
		END {print total + 0, addresses + 0, domains + 0, asns + 0}
	' "$skynetrules")"
	# shellcheck disable=SC2086 # Four validated numeric fields are split intentionally.
	set -- $rulestatuscounts
	echo "[i] Registered Rules: ${1:-0} (${2:-0} IP/CIDR, ${3:-0} Domain, ${4:-0} ASN)"
	if [ -s "$rulestatusmanifest" ]; then
		echo
		printf '%-11s | %-42s | %-8s | %-9s | %s\n' "Policy" "Domain" "Answers" "State" "Last Success"
		printf '%-11s-+-%-42s-+-%-8s-+-%-9s-+-%s\n' "-----------" "------------------------------------------" "--------" "---------" "--------------------"
		while IFS="$(printf '\t')" read -r _domainversion domainstatustarget domainstatusvalue domainstatusstate domainstatuscount _domainchecked domainstatussuccess _domainchanged _domainfield9 _domainfield10 _domainfield11; do
			printf '%-11s | %-42s | %-8s | %-9s | %s\n' "$domainstatustarget" "$domainstatusvalue" "$domainstatuscount" "$domainstatusstate" "$(Format_Threat_Feed_Time "$domainstatussuccess")"
		done < "$rulestatusmanifest"
	elif [ "${3:-0}" -gt "0" ]; then
		echo "[i] Domain health will be available after the next rule refresh"
	fi
}

Build_Domain_Rule_Action_Detail() {
	# Summarise the committed observed state without turning action history into a
	# second state store. The manifest remains authoritative for current health.
	awk -F '\t' -v old="${domainmanifestold:-}" '
		function load_old(line, field, key) {
			split(line, field, "\t")
			if (field[1] != "D2") return
			key = field[2] SUBSEP field[3]
			old_state[key] = field[4]; old_count[key] = field[5]
			old_hash[key] = field[10]
		}
		BEGIN {
			if (old != "") {
				while ((getline line < old) > 0) load_old(line)
				close(old)
			}
		}
		$1 == "D2" {
			key = $2 SUBSEP $3; seen[key] = 1; entries += $5
			state[$4]++
			hash = $10
			if (!(key in old_state) || old_state[key] != $4 || old_count[key] != $5 || old_hash[key] != hash) changed++
		}
		END {
			for (key in old_state) if (!(key in seen)) changed++
			printf "%d domains changed; %d current, %d cached, %d empty, %d expired, %d failed; %d addresses", \
				changed + 0, state["current"] + 0, state["cached"] + 0, state["empty"] + 0, \
				state["expired"] + 0, state["failed"] + 0, entries + 0
		}
	' "$rulestatusmanifest" 2>/dev/null
}

Dispatch_Rules() {
	case "$2" in
		status)
			[ "$#" -eq "2" ] || { echo "[*] Usage: firewall rules status"; echo; return 2; }
			Print_Rule_Status
			echo
			nolog="2"
			nocfg="1"
		;;
		remove)
			if [ "$#" -ne "3" ] || ! printf '%s\n' "$3" | grep -qE '^r[0-9]+(-[0-9]+)?$'; then
				echo "[*] Usage: firewall rules remove <rule-id>"; echo; return 2
			fi
			Check_Lock "$@" || return 1
			Require_Running
			Require_Rule_Registry
			Purge_Logs
			Remove_Registered_Rule_ID "$3"
			ruleremovestatus="$?"
			if [ "$ruleremovestatus" = "2" ]; then echo "[*] Rule ID Not Found"; echo; return 2; fi
			[ "$ruleremovestatus" = "0" ] || { echo "[*] Failed To Remove Rule - Existing Rules Retained"; echo; return 1; }
			Queue_Action success rules remove "$ruleremovetarget" "$ruleremovetype" "$ruleremovevalue" "${ruleremovecomment#C}" \
				|| Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		refresh)
			[ "$#" -eq "2" ] || { echo "[*] Usage: firewall rules refresh"; echo; return 2; }
			Check_Lock "$@" || return 1
			Require_Running
			Require_Rule_Registry
			Require_Time
			Purge_Logs
			echo "[i] Refreshing Domain Rules"
			if ! Update_Domain_Rules "$skynetrules" refresh; then
				Queue_Action failed rules refresh all domain "registered domains" "Resolution failed" || true
				echo "[*] Failed To Refresh Domain Rules - Existing Rules Retained"
				echo
				return 1
			fi
			rulerefreshasn="1"
			asnrefreshchanged="0"
			asnrefreshcached=""
			if [ "${SKYNET_ACTION_ORIGIN:-}" = "cron" ] && [ "$(date +%H)" != "00" ]; then
				rulerefreshasn="0"
			fi
			if [ "$rulerefreshasn" = "1" ]; then
				echo "[i] Refreshing ASN Rules"
				if ! Refresh_Registered_ASN_Rules; then
					Rollback_Domain_Rule_Update || Log error -s "Failed To Restore Rule Refresh State"
					Queue_Action failed rules refresh all asn "${asnrefreshvalue:-registered ASNs}" "${asnrefreshfailure:-Source or apply failure}" || true
					echo "[*] Failed To Refresh ASN Rules - Complete Previous Rule State Restored"
					echo
					return 1
				fi
				while IFS="$(printf '\t')" read -r asnwarningtarget asnwarningvalue asnwarningreason; do
					Queue_Action degraded rules refresh "$asnwarningtarget" asn "$asnwarningvalue" "$asnwarningreason - Cached Ranges Retained" \
						|| Log error -s "Failed To Queue ASN Refresh Warning"
				done < "$asnrefreshwarnings"
				rm -f "$asnrefreshwarnings"
			fi
			if awk -F '\t' '($1 == "D2") && $4 != "current" {found = 1} END {exit !found}' "$rulestatusmanifest" 2>/dev/null; then
				rulerefreshresult="degraded"
				echo "[!] Domain Rules Refreshed With Degraded Sources"
			else
				rulerefreshresult="success"
			fi
			[ -z "$asnrefreshcached" ] || rulerefreshresult="degraded"
			rulerefreshentries="$(awk -F '\t' '$1 == "R2" && ($4 == "domain" || $4 == "asn") && $7 == "enabled" {count++} END {print count + 0}' "$skynetrules") logical rules"
			rulerefreshdetail="$(Build_Domain_Rule_Action_Detail)"
			if [ "$asnrefreshchanged" = "1" ]; then rulerefreshdetail="$rulerefreshdetail; ASN ranges updated"; fi
			[ -z "$asnrefreshcached" ] || rulerefreshdetail="$rulerefreshdetail; cached ASN ranges retained: $asnrefreshcached"
			[ "$rulerefreshasn" = "1" ] || rulerefreshdetail="$rulerefreshdetail; ASN refresh not due"
			rulerefreshduration="$(($(Uptime_Seconds) - stime))"
			rulerefreshdetail="$rulerefreshdetail; ${rulerefreshduration}s"
			# Check times change on every refresh; journal only changed content or
			# health, while keeping degraded and failed results visible.
			if [ "${rulerefreshdetail%% *}" -gt "0" ] || [ "$asnrefreshchanged" = "1" ] || [ "$rulerefreshresult" != "success" ]; then
				Queue_Action "$rulerefreshresult" rules refresh all logical "$rulerefreshentries" "$rulerefreshdetail" || Log error -s "Failed To Queue Rule Refresh"
			fi
			[ "${SKYNET_ACTION_ORIGIN:-}" = "webui" ] || Generate_WebUI_Settings || Log error -s "Failed To Refresh WebUI Rule Data"
			return 0
		;;
		*) Command_Not_Recognized ;;
	esac
}

Dispatch_Unban() {
	Check_Lock "$@" || return 1
	Require_Running
	Require_Rule_Registry
	Purge_Logs
	case "$2" in
		ip)
			unbanlist="$(Normalize_Arguments_From 3 "$@")" || { echo "[*] IP Field Can't Be Empty"; echo; exit 2; }
			for unbanentry in $unbanlist; do
				if ! printf '%s\n' "$unbanentry" | Is_IP; then echo "[*] $unbanentry Is Not A Valid IP"; echo; exit 2; fi
			done
			unbanlist="$(List_To_Lines "$unbanlist" | Normalize_IPSet_Entries ip)" \
				&& unbanlist="$(Normalize_List "$unbanlist")" || return 2
			echo "[i] Unbanning $unbanlist"
			Apply_Registered_Manual_Rules remove ban ip "" "$unbanlist"
			unbanstatus="$?"
			if [ "$unbanstatus" = "2" ]; then echo "[*] Manual IP Rule Not Found"; echo; exit 2; fi
			[ "$unbanstatus" = "0" ] || { echo; exit 1; }
			Queue_Action success rules remove ban ip "$unbanlist" "" || Log error -s "Failed To Queue Rule Action"
			for unbanentry in $unbanlist; do
				if Ban_Value_Is_Covered ip "$unbanentry"; then echo "[!] $unbanentry Remains Covered By Another Rule"; fi
			done
			return 0
		;;
		range)
			unbanlist="$(Normalize_Arguments_From 3 "$@")" || { echo "[*] Range Field Can't Be Empty"; echo; exit 2; }
			for unbanentry in $unbanlist; do
				if ! printf '%s\n' "$unbanentry" | Is_Range; then echo "[*] $unbanentry Is Not A Valid Range"; echo; exit 2; fi
			done
			unbanlist="$(List_To_Lines "$unbanlist" | Normalize_IPSet_Entries range)" \
				&& unbanlist="$(Normalize_List "$unbanlist")" || return 2
			echo "[i] Unbanning $unbanlist"
			Apply_Registered_Manual_Rules remove ban range "" "$unbanlist"
			unbanstatus="$?"
			if [ "$unbanstatus" = "2" ]; then echo "[*] Manual Range Rule Not Found"; echo; exit 2; fi
			[ "$unbanstatus" = "0" ] || { echo; exit 1; }
			Queue_Action success rules remove ban range "$unbanlist" "" || Log error -s "Failed To Queue Rule Action"
			for unbanentry in $unbanlist; do
				if Ban_Value_Is_Covered range "$unbanentry"; then echo "[!] $unbanentry Remains Covered By Another Rule"; fi
			done
			return 0
		;;
		domain)
			shift 2
			[ "$#" -gt "0" ] || { echo "[*] Domain Field Can't Be Empty"; echo; exit 2; }
			domainlist=""
			for domaininput in "$@"; do
				domain="$(Normalize_Domain "$domaininput")" || { echo "[*] $domaininput Is Not A Valid Domain"; echo; exit 2; }
				case " $domainlist " in *" $domain "*) continue ;; esac
				domainlist="${domainlist}${domainlist:+ }$domain"
			done
			echo "[i] Removing $domainlist From Blacklist"
			Stage_Rule_Registry remove ban domain "$domainlist" ""
			domainstatus="$?"
			if [ "$domainstatus" = "2" ]; then echo "[*] Domain Rule Not Found"; echo; exit 2; fi
			[ "$domainstatus" = "0" ] || { echo "[*] Failed To Stage Domain Rules"; echo; exit 1; }
			Update_Domain_Rules "$rulestagefile" cached || { echo "[*] Failed To Update Domain Rules - Existing Rules Retained"; echo; exit 1; }
			Queue_Action success rules remove ban domain "$domainlist" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		comment)
			[ "$#" -eq "3" ] && [ -n "$3" ] || { echo "[*] Syntax: firewall unban comment \"text\""; echo; exit 2; }
			echo "[i] Removing Bans With Comment Containing ($3)"
			Remove_Registered_Comment_Rules ban "$3"
			unbancommentstatus="$?"
			[ "$unbancommentstatus" != "2" ] || { echo "[*] No Manual Ban Comments Matched"; echo; exit 2; }
			[ "$unbancommentstatus" = "0" ] || { echo; exit 1; }
			Queue_Action success rules remove ban comment "$registeredcommententries" "$3" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		country)
			countryclearoldlist="$countrylist"
			Begin_Country_Policy || { echo "[*] Failed To Snapshot Existing Country State"; echo; exit 1; }
			echo "[i] Removing Previous Country Bans (${countrylist})"
			if ! Remove_IPSet_Entries Skynet-BlockedRanges "Country: "; then
				Restore_Country_Policy; echo; exit 1
			fi
			countrylist=""
			echo "[i] Saving Changes"
			if Commit_Country_Policy; then
				Queue_Action success countries remove blocked country "$countryclearoldlist" || Log error -s "Failed To Queue Country Action"
				return 0
			fi
			echo "[*] Failed To Save Country Changes"
			echo
			exit 1
		;;
		asn)
			shift 2
			asnlist="$(Normalize_ASN_Arguments "$@")" || { echo "[*] ASN Values Must Use AS Followed By Up To Six Digits"; echo; exit 2; }
			echo "[i] Removing Previous $asnlist Bans"
			Apply_Registered_ASN_Rules remove ban "$asnlist"
			asnstatus="$?"
			if [ "$asnstatus" = "2" ]; then echo "[*] ASN Rule Not Found"; echo; exit 2; fi
			[ "$asnstatus" = "0" ] || { echo; exit 1; }
			Queue_Action success rules remove ban asn "$asnlist" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		malware)
			echo "[i] Removing Previous Malware Blacklist Entries"
			Remove_Automatic_Bans comment "BanMalware" \
				|| { echo "[*] Failed To Remove Malware Entries - Existing Bans Retained"; echo; exit 1; }
			Queue_Action success feeds remove malware blacklist "all malware entries" "" || Log error -s "Failed To Queue Malware Action"
			return 0
		;;
		nomanual)
			echo "[i] Removing All Non-Manual Bans"
			Remove_Automatic_Bans all "" \
				|| { echo "[*] Failed To Remove Non-Manual Bans - Existing Bans Retained"; echo; exit 1; }
			iptables -Z PREROUTING -t raw
			Queue_Action success rules remove ban automatic "non-manual bans" "" || Log error -s "Failed To Queue Rule Action"
			nocfg="1"
			return 0
		;;
		all)
			echo "[i] Removing All $((blacklist1count + blacklist2count)) Entries From Blacklist"
			Clear_All_Bans || { echo "[*] Failed To Clear Blacklist - Existing Rules Retained"; echo; exit 1; }
			iptables -Z PREROUTING -t raw
			Queue_Action success rules remove ban all "all blacklist entries" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		*)
			Command_Not_Recognized
		;;
		esac
}

Dispatch_Ban() {
	if [ "$2:$3" = "country:status" ]; then
		[ "$#" -eq "3" ] || { echo "[*] Usage: firewall ban country status"; echo; return 2; }
		Print_Country_Status
		echo
		nolog="2"
		nocfg="1"
		return 0
	fi
	Check_Lock "$@" || return 1
	Require_Running
	Require_Rule_Registry
	Require_Time
	Purge_Logs
	case "$2" in
		ip)
			shift 2
			Parse_Ban_Arguments ip 242 "$@" || { echo "[*] $parsederror"; echo; exit 2; }
			Require_Time
			banlist="$parsedentries"
			desc="$parsedcomment"
			echo "[i] Banning $banlist"
			Apply_Registered_Manual_Rules add ban ip "$desc" "$banlist" "$parsedexpires" || { echo; exit 1; }
			banresult="success"
			if [ "$parsedexpires" -gt "0" ] && [ "$rulestagepermanent" -gt "0" ]; then
				banresult="degraded"
				echo "[!] Existing Permanent Rule Retained"
			fi
			banwhitelistwarning="0"
			for banentry in $banlist; do IP_Is_Whitelisted "$banentry" && banwhitelistwarning="1"; done
			if [ "$banwhitelistwarning" = "1" ]; then
				banresult="degraded"
				echo "[!] Whitelist Precedence Prevents One Or More Bans From Being Enforced"
			fi
			if [ "$parsedexpires" -gt "0" ]; then bandetail="${desc}${desc:+; }Expires $(Format_Threat_Feed_Time "$parsedexpires")"; else bandetail="$desc"; fi
			if [ "$rulestagechanged" -gt "0" ]; then
				Queue_Action "$banresult" rules add ban ip "$banlist" "$bandetail" || Log error -s "Failed To Queue Rule Action"
			fi
			return 0
		;;
		range)
			shift 2
			Parse_Ban_Arguments range 242 "$@" || { echo "[*] $parsederror"; echo; exit 2; }
			Require_Time
			banlist="$parsedentries"
			desc="$parsedcomment"
			echo "[i] Banning $banlist"
			Apply_Registered_Manual_Rules add ban range "$desc" "$banlist" "$parsedexpires" || { echo; exit 1; }
			banresult="success"
			if [ "$parsedexpires" -gt "0" ] && [ "$rulestagepermanent" -gt "0" ]; then
				banresult="degraded"
				echo "[!] Existing Permanent Rule Retained"
			fi
			banwhitelistwarning="0"
			for banentry in $banlist; do IP_Is_Whitelisted "${banentry%%/*}" && banwhitelistwarning="1"; done
			if [ "$banwhitelistwarning" = "1" ]; then
				banresult="degraded"
				echo "[!] Whitelist Precedence Prevents One Or More Bans From Being Enforced"
			fi
			if [ "$parsedexpires" -gt "0" ]; then bandetail="${desc}${desc:+; }Expires $(Format_Threat_Feed_Time "$parsedexpires")"; else bandetail="$desc"; fi
			if [ "$rulestagechanged" -gt "0" ]; then
				Queue_Action "$banresult" rules add ban range "$banlist" "$bandetail" || Log error -s "Failed To Queue Rule Action"
			fi
			return 0
		;;
		domain)
			Require_Time
			Require_Connection
			shift 2
			[ "$#" -gt "0" ] || { echo "[*] Domain Field Can't Be Empty"; echo; exit 2; }
			domainbatchlist=""
			for domaininput in "$@"; do
				domain="$(Normalize_Domain "$domaininput")" || { echo "[*] $domaininput Is Not A Valid Domain"; echo; exit 2; }
				case " $domainbatchlist " in *" $domain "*) continue ;; esac
				domainbatchlist="${domainbatchlist}${domainbatchlist:+ }$domain"
			done
			echo "[i] Adding $domainbatchlist To Blacklist"
			Stage_Rule_Registry add ban domain "$domainbatchlist" "" || { echo "[*] Failed To Stage Domain Rules"; echo; exit 1; }
			Update_Domain_Rules "$rulestagefile" required || { echo "[*] Unable To Resolve Domain Rules - Existing Rules Retained"; echo; exit 1; }
			Queue_Action success rules add ban domain "$domainbatchlist" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		country)
			# Validate and de-duplicate the complete request before downloading or
			# changing any existing country bans.
			if [ "$3" = "refresh" ]; then
				[ "$#" -eq "3" ] || { echo "[*] Usage: firewall ban country refresh"; echo; exit 2; }
				[ -n "$countrylist" ] || { echo "[*] No Countries Are Currently Selected"; echo; exit 2; }
				country_raw="$countrylist"
			else
				country_raw="$(Normalize_Arguments_From 3 "$@")" || { echo "[*] Country Field Can't Be Empty"; echo; exit 2; }
			fi
			if ! countrylinklist="$(printf '%s\n' "$country_raw" | awk '
				{
					for (i = 1; i <= NF; i++) {
						code = tolower($i)
						if (code !~ /^[a-z][a-z]$/) exit 2
						if (!seen[code]++) {
							if (output != "") output = output " "
							output = output code
						}
					}
				}
				END { if (output != "") print output }')"; then
				echo "[✘] Country Codes Must Contain Two Letters"
				echo
				exit 2
			fi
			for countrycode in $countrylinklist; do
				if ! Is_Country_Code "$countrycode"; then
					echo "[✘] $countrycode Is Not A Supported Country Code"
					echo
					exit 2
				fi
			done

			countryoldlist="$countrylist"
			countryactionadded=""
			for countrycode in $countrylinklist; do
				case " $countryoldlist " in
					*" $countrycode "*) ;;
					*) countryactionadded="${countryactionadded}${countryactionadded:+ }$countrycode" ;;
				esac
			done
			countryactionremoved=""
			for countrycode in $countryoldlist; do
				case " $countrylinklist " in
					*" $countrycode "*) ;;
					*) countryactionremoved="${countryactionremoved}${countryactionremoved:+ }$countrycode" ;;
				esac
			done
			echo "[i] Banning Known IP Ranges For (${countrylinklist})"
			echo "[i] Downloading Lists, Filtering IPv4 Ranges & Applying Blacklists"
			if ! Build_Country_Update "$countrylinklist"; then
				if [ "$3" = "refresh" ]; then
					Publish_Country_Refresh_Failure "$countrylist" || Log error -s "Failed To Publish Country Source Health"
					[ "${SKYNET_ACTION_ORIGIN:-}" = "webui" ] || Generate_WebUI_Settings || Log error -s "Failed To Refresh WebUI Country Data"
				fi
				rm -f "$countrytmp" "$TMP_DIR"/country.*.raw "$TMP_DIR"/country.*.zone "$TMP_DIR"/country.*.result
				exit 1
			fi
			# A source refresh is an activity only when its validated content hash
			# changes. Newly selected countries are reported by the add event below.
			countryactionrefreshed=""
			for countrycode in $countrylinklist; do
				case " $countryactionadded " in *" $countrycode "*) continue ;; esac
				countryactionhash=""
				if [ -s "$TMP_DIR/country.${countrycode}.result" ]; then
					IFS="$(printf '\t')" read -r _countryactionstate _countryactionentries _countryactionchecked _countryactionsuccess countryactionhash _countryactionchanged _countryactionreason < "$TMP_DIR/country.${countrycode}.result"
				fi
				countryactionoldhash="$(awk -F '\t' -v code="$countrycode" '$1 == code {print $7; exit}' "$countrycachemanifest" 2>/dev/null)"
				if [ -n "$countryactionhash" ] && [ "$countryactionhash" != "-" ] \
					&& [ "$countryactionhash" != "$countryactionoldhash" ]; then
					countryactionrefreshed="${countryactionrefreshed}${countryactionrefreshed:+ }${countrycode}"
				fi
			done

			Begin_Country_Policy || { echo "[*] Failed To Snapshot Existing Country State"; echo; exit 1; }
			if ! Replace_Range_IPSet_Entries "Country: " "$countrytmp" "$countrypolicydir/live"; then
				Restore_Country_Policy
				rm -f "$countrytmp"
				echo "[*] Failed To Apply Country Bans"
				exit 1
			fi

			countrylist="$countrylinklist"
			echo "[i] Saving Changes"
			if ! Commit_Country_Policy; then
				rm -f "$countrytmp"
				echo "[*] Failed To Save Country Changes"
				echo
				exit 1
			fi
			if [ -n "$countrydegraded" ]; then
				echo "[!] Country Blocking Updated Using Cached Data (${countrydegraded})"
				countryactionresult="degraded"
			else
				countryactionresult="success"
			fi
			if [ -n "$countryactionadded" ] || [ -n "$countryactionremoved" ]; then
				if [ -n "$countryactionremoved" ]; then
					Queue_Action "$countryactionresult" countries remove blocked country "$countryactionremoved" "${countrydegraded:-}" || Log error -s "Failed To Queue Removed Countries"
				fi
				if [ -n "$countryactionadded" ]; then
					Queue_Action "$countryactionresult" countries add blocked country "$countryactionadded" "${countrydegraded:-}" || Log error -s "Failed To Queue Added Countries"
				fi
			elif [ -n "$countryactionrefreshed" ]; then
				Queue_Action "$countryactionresult" countries refresh blocked country "$countryactionrefreshed" "${countrydegraded:-}" || Log error -s "Failed To Queue Country Action"
			fi
			nocfg="1"
			rm -f "$countrytmp"
			unset "countryactionadded" "countryactionremoved" "countryactionrefreshed" "countryactionhash" "countryactionoldhash"
			[ "${SKYNET_ACTION_ORIGIN:-}" = "webui" ] || Generate_WebUI_Settings || Log error -s "Failed To Refresh WebUI Country Data"
			return 0
		;;
		asn)
			Require_Time
			Require_Connection
			shift 2
			Parse_Ban_Arguments asn 242 "$@" || { echo "[*] $parsederror"; echo "[*] Usage: firewall ban asn AS123 [AS456 ...] [timeout 1h] [comment \"text\"]"; echo; exit 2; }
			asnlist="$parsedentries"
			echo "[i] Adding $asnlist To Blacklist"
			Apply_Registered_ASN_Rules add ban "$asnlist" "$parsedexpires" "$parsedcomment"
			asnstatus="$?"
			if [ "$asnstatus" != "0" ]; then
				if [ "$asnstatus" = "2" ]; then echo "[*] An ASN Range Is Already Owned By Another Rule"; else echo "[*] Failed To Download Or Apply $asnlist"; fi
				echo
				exit "$asnstatus"
			fi
			asnresult="success"
			if [ "$parsedexpires" -gt "0" ] && [ "$rulestagepermanent" -gt "0" ]; then
				asnresult="degraded"
				echo "[!] Existing Permanent Rule Retained"
			fi
			asndetail="$parsedcomment"
			if [ "$parsedexpires" -gt "0" ]; then asndetail="${asndetail}${asndetail:+; }Expires $(Format_Threat_Feed_Time "$parsedexpires")"; fi
			if [ "$rulestagechanged" -gt "0" ]; then
				Queue_Action "$asnresult" rules add ban asn "$asnlist" "$asndetail" || Log error -s "Failed To Queue Rule Action"
			fi
			return 0
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Prepare_Malware_Update() {
	feedselectioncandidate="$TMP_DIR/feed-selection"
	feedselectionbase="$TMP_DIR/feed-selection-base"
	feedselectionchanged="0"
	feedselectionpublished="0"
	feedselectionoperation="$2"
	feedselectionvalues=""
	feedtemplaterequest=""
	case "$feedselectionoperation" in
		""|reset) [ "$#" -le 2 ] || return 2 ;;
		add|remove|include)
			feedselectionvalues="$(Normalize_Arguments_From 3 "$@")" || return 2
		;;
		exclude)
			if [ "$3" != "reset" ] && [ -n "$3" ]; then
				feedselectionvalues="$(Normalize_Arguments_From 3 "$@")" || return 2
			elif [ "$#" -gt 3 ]; then return 2
			fi
		;;
		http://*|https://*) [ "$#" -eq 2 ] || return 2; feedtemplaterequest="$2" ;;
		*) echo "[*] Usage: firewall banmalware [add URL...|remove NAME...|include NAME...|exclude NAME...|reset]"; return 2 ;;
	esac
	case "$feedselectionoperation" in remove|include|exclude)
		for feedselectionname in $feedselectionvalues; do
			case "$feedselectionname" in ""|*[!A-Za-z0-9._-]*) echo "[*] Invalid Malware Source Name"; return 2 ;; esac
		done
	;; esac
	mkdir -p "$skynetloc/lists" || return 1
	Read_Managed_Feed_Selection "$feedselectionbase"
	feedreadstatus="$?"
	case "$feedreadstatus" in
		0|3) ;;
		*)
			if [ "$feedselectionoperation" != "reset" ] && [ -z "$feedtemplaterequest" ]; then
				echo "[*] Invalid Saved Malware Source Selection"
				return 1
			fi
			feedreadstatus="3"
		;;
	esac
	if [ "$feedselectionoperation" = "reset" ]; then
		feedtemplaterequest="https://raw.githubusercontent.com/Adamm00/IPSet_ASUS/master/filter.list"
		customlisturl=""
		excludelists=""
	elif [ -n "$feedtemplaterequest" ]; then
		customlisturl="$feedtemplaterequest"
		excludelists=""
	elif [ "$feedreadstatus" = "3" ]; then
		feedtemplaterequest="$customlisturl"
		[ -n "$feedtemplaterequest" ] || feedtemplaterequest="https://raw.githubusercontent.com/Adamm00/IPSet_ASUS/master/filter.list"
	fi
	if [ -n "$feedtemplaterequest" ]; then
		echo "[i] Importing Malware Source Template"
		Curl_Fetch -o "$TMP_DIR/feed-template" "$feedtemplaterequest" || { echo "[*] Failed To Download Malware Source Template"; return 1; }
		if [ "$feedreadstatus" != "0" ]; then : > "$feedselectionbase" || return 1; fi
		if ! Build_Threat_Feed_Manifest "$TMP_DIR/feed-template" "$feedselectioncandidate" "$excludelists" "$feedselectionbase" \
			|| ! Validate_Managed_Feed_Selection "$feedselectioncandidate"; then
			echo "[*] Failed To Process Filter List"
			return 2
		fi
	else
		cp -f "$feedselectionbase" "$feedselectioncandidate" || return 1
	fi
	case "$feedselectionoperation" in
		add)
			awk -F '\t' '{print $2}' "$feedselectioncandidate" > "$TMP_DIR/feed-urls" || return 1
			List_To_Lines "$feedselectionvalues" >> "$TMP_DIR/feed-urls" || return 1
			feedselectionexcluded="$(awk -F '\t' '$3 == "excluded" {printf "%s%s", sep, $1; sep=" "}' "$feedselectioncandidate")" || return 1
			if ! Build_Threat_Feed_Manifest "$TMP_DIR/feed-urls" "$TMP_DIR/feed-added" "$feedselectionexcluded" "$feedselectioncandidate" \
				|| ! mv -f "$TMP_DIR/feed-added" "$feedselectioncandidate"; then
				echo "[*] Invalid Malware Source URL"
				return 2
			fi
		;;
		remove|include|exclude)
			feedinvalid="$(Validate_Threat_Feed_Selection "$feedselectioncandidate" "$feedselectionvalues")" \
				|| { echo "[*] Malware Source Not Found: $feedinvalid"; return 2; }
			awk -F '\t' -v OFS='\t' -v mode="$feedselectionoperation" -v names="$feedselectionvalues" '
				BEGIN {split(names, values, " "); for(i in values) selected[tolower(values[i])] = 1}
				{
					matchname = tolower($1) in selected
					if (mode == "remove" && matchname) next
					if (mode == "include" && matchname) $3 = "enabled"
					if (mode == "exclude") $3 = matchname ? "excluded" : "enabled"
					print
				}' "$feedselectioncandidate" > "$TMP_DIR/feed-edited" \
				&& mv -f "$TMP_DIR/feed-edited" "$feedselectioncandidate" || return 1
		;;
	esac
	Validate_Managed_Feed_Selection "$feedselectioncandidate" \
		|| { echo "[*] At Least One Valid Malware Source Must Remain Enabled"; return 2; }
	# Feed caches are ordinary files. A directory or symlink must never become
	# a download destination, including for an excluded source retained on disk.
	while IFS="$(printf '\t')" read -r feedcachename _feedcacheurl _feedcachestate; do
		feedcachetarget="${skynetloc}/lists/$feedcachename"
		if [ -L "$feedcachetarget" ] || { [ -e "$feedcachetarget" ] && [ ! -f "$feedcachetarget" ]; }; then
			echo "[*] Invalid Malware Cache File ($feedcachename)"
			return 1
		fi
	done < "$feedselectioncandidate"
	excludelists="$(awk -F '\t' '$3 == "excluded" {printf "%s%s", sep, $1; sep=" "}' "$feedselectioncandidate")" || return 1
	if ! cmp -s "$feedselectioncandidate" "$skynetloc/lists/.selection"; then
		# Keep cache bindings and diagnostics consistent if a proposed membership
		# change cannot be committed together with the blacklist.
		for feedprevious in selection manifest sources; do
			if [ -f "$skynetloc/lists/.$feedprevious" ]; then
				cp -f "$skynetloc/lists/.$feedprevious" "$TMP_DIR/feed-previous.$feedprevious" || return 1
			fi
		done
		feednewcachelist="$TMP_DIR/feed-new-cache-names"
		: > "$feednewcachelist" || return 1
		while IFS="$(printf '\t')" read -r feednewcachename _feednewcacheurl _feednewcachestate; do
			if [ ! -e "${skynetloc}/lists/$feednewcachename" ] && [ ! -L "${skynetloc}/lists/$feednewcachename" ]; then
				printf '%s\n' "$feednewcachename" >> "$feednewcachelist" || return 1
			fi
		done < "$feedselectioncandidate"
		feedselectionchanged="1"
		feedselectiontransactionactive="1"
	fi
	[ -z "$excludelists" ] || echo "[i] Excluding Lists: $excludelists"
	return 0
}

Fetch_Threat_Feed_Sources() {
	# Revalidate URL-bound caches with If-Modified-Since. Workers publish small
	# result files because background subshell assignments cannot update BusyBox
	# ash's parent process.
	# Old completion records must not conceal a worker that cannot publish.
	while IFS="$feedtab" read -r list _feedurl selection; do
		[ "$selection" != "enabled" ] || rm -f "$TMP_DIR/feed.${list}.result" || return 1
	done < "$feedmanifest"
	Start_Background_Jobs
	while IFS="$feedtab" read -r list url selection feedbound oldsuccess _feedoldcount _feedoldhash _feedoldchanged; do
		[ "$selection" = "enabled" ] || continue
		(
			listfile="${skynetloc}/lists/$list"
			listtmp="${skynetloc}/lists/${list}.tmp.$$"
			feedresult="$TMP_DIR/feed.${list}.result"
			cachevalid="0"
			rm -f "$listtmp" || exit 1
			if [ -s "$listfile" ] && [ "$feedbound" = "1" ]; then
				cachevalid="1"
				case "$oldsuccess" in ""|0|*[!0-9]*) oldsuccess="$(date -r "$listfile" +%s 2>/dev/null || printf 0)" ;; esac
				downloadcode="$(Curl_Fetch -z "$listfile" -o "$listtmp" -w '%{http_code}' "$url")"
				downloadstatus="$?"
			else
				downloadcode="$(Curl_Fetch -o "$listtmp" -w '%{http_code}' "$url")"
				downloadstatus="$?"
			fi

			if [ "$downloadstatus" = "0" ] && [ "$downloadcode" = "304" ] && [ "$cachevalid" = "1" ]; then
				rm -f "$listtmp"
				Write_Threat_Feed_Result "$feedresult" current "$feedchecked" "$feedchecked" || exit 1
				echo "[✔] Up To Date $url"
			elif [ "$downloadstatus" = "0" ] && [ -s "$listtmp" ] && dos2unix "$listtmp"; then
				Write_Threat_Feed_Result "$feedresult" downloaded "$feedchecked" "$feedchecked" || exit 1
				echo "[✔] Downloaded $url"
			elif [ "$cachevalid" = "1" ]; then
				rm -f "$listtmp"
				Write_Threat_Feed_Result "$feedresult" cached "$feedchecked" "$oldsuccess" || exit 1
				echo "[!] Download Failed - Checking Cached $url"
			else
				rm -f "$listtmp"
				Write_Threat_Feed_Result "$feedresult" failed "$feedchecked" 0 || exit 1
				echo "[✘] Download Failed $url"
			fi
		) &
		Wait_Background_Job_Slot 4
	done < "$feedmetadata"
	Wait_Background_Jobs
	while IFS="$feedtab" read -r list _feedurl selection; do
		[ "$selection" != "enabled" ] || Read_Threat_Feed_Result "$TMP_DIR/feed.${list}.result" || return 1
	done < "$feedmanifest"
	return 0
}

Consolidate_Threat_Feed_Sources() {
	# Prepare parser output and source results. A failed source remains in the
	# health snapshot; buildstatus/feedfailed prevent subsequent policy apply.
	# Phase 2: consolidate staged downloads and retained caches in one parser pass. New
	# files replace their cache only after the parser confirms usable entries.
	feedfiles="$TMP_DIR/feed-files"
	feedcounts="$TMP_DIR/feed-counts"
	malwaretmp="$TMP_DIR/malware"
	mkdir -p "$feedfiles" || { Restore_Threat_Feed_Selection; echo "[*] Unable To Prepare Malware Sources"; echo; return 1; }
	malwareunchanged="0"
	if Reuse_Threat_Feed_Policy; then
		malwareunchanged="1"
		buildstatus="0"
		Join_Threat_Feed_Counts "$feedcounts" "$feedmetadata" "$feedcountmetadata" \
			|| { Restore_Threat_Feed_Selection; return 1; }
	else
		while IFS="$feedtab" read -r list url selection feedbound oldsuccess feedoldcount feedoldhash _feedoldchanged; do
			listfile="${skynetloc}/lists/$list"
			listtmp="${skynetloc}/lists/${list}.tmp.$$"
			feedresult="$TMP_DIR/feed.${list}.result"
			if [ "$selection" = "enabled" ]; then
				Read_Threat_Feed_Result "$feedresult" || { Restore_Threat_Feed_Selection; return 1; }
				case "$feedstate" in
					downloaded) [ -s "$listtmp" ] && ln -s "$listtmp" "$feedfiles/$list" ;;
					current|cached) [ -s "$listfile" ] && ln -s "$listfile" "$feedfiles/$list" ;;
				esac
			elif [ "$selection" = "excluded" ] && [ -s "$listfile" ] && [ "$feedbound" = "1" ]; then
				# A count is reusable only for the exact validated bytes and URL. Older
				# manifests or changed caches take the normal parser path.
				feedcachehash="$(SHA256_Hash "$listfile")" || { Restore_Threat_Feed_Selection; return 1; }
				if [ "${feedcachehash%% *}" = "$feedoldhash" ] && [ "$feedoldcount" -gt 0 ]; then
					printf '%s\t%s\n' "$list" "$feedoldcount" >> "$feedreusedcounts" \
						|| { Restore_Threat_Feed_Selection; return 1; }
				else
					ln -s "$listfile" "$feedfiles/$list" || { Restore_Threat_Feed_Selection; return 1; }
				fi
			fi
		done < "$feedmetadata"
		Build_Malware_Restore "$feedmanifest" "$malwaretmp" "$feedcounts" "$feedreusedcounts"
		buildstatus="$?"
		Join_Threat_Feed_Counts "$feedcounts" "$feedmetadata" "$feedcountmetadata" \
			|| { Restore_Threat_Feed_Selection; return 1; }

		# A syntactically downloaded file can still contain no usable public IPv4
		# data. Fall back to its matching validated cache, then rebuild once.
		feedrebuild="0"
		while IFS="$feedtab" read -r list url selection feedbound oldsuccess _feedoldcount _feedoldhash _feedoldchanged feedentries; do
			[ "$selection" = "enabled" ] || continue
			feedresult="$TMP_DIR/feed.${list}.result"
			Read_Threat_Feed_Result "$feedresult" || { Restore_Threat_Feed_Selection; return 1; }
			case "$feedentries" in ""|0|*[!0-9]*)
				listfile="${skynetloc}/lists/$list"
				if [ "$feedstate" = "downloaded" ] && [ -s "$listfile" ] && [ "$feedbound" = "1" ]; then
					case "$oldsuccess" in ""|0|*[!0-9]*) oldsuccess="$(date -r "$listfile" +%s 2>/dev/null || printf 0)" ;; esac
					rm -f "$feedfiles/$list" "${skynetloc}/lists/${list}.tmp.$$"
					ln -s "$listfile" "$feedfiles/$list"
					Write_Threat_Feed_Result "$feedresult" cached "$feedchecked" "$oldsuccess" \
						|| { Restore_Threat_Feed_Selection; return 1; }
					feedrebuild="1"
				else
					rm -f "$feedfiles/$list" "${skynetloc}/lists/${list}.tmp.$$"
					Write_Threat_Feed_Result "$feedresult" failed "$feedresultchecked" "$feedresultsuccess" \
						|| { Restore_Threat_Feed_Selection; return 1; }
				fi
			;;
			*)
				if [ "$feedstate" = "downloaded" ]; then
					if mv -f "${skynetloc}/lists/${list}.tmp.$$" "${skynetloc}/lists/$list" \
						&& rm -f "$feedfiles/$list" && ln -s "${skynetloc}/lists/$list" "$feedfiles/$list"; then
						Write_Threat_Feed_Result "$feedresult" current "$feedresultchecked" "$feedresultsuccess" \
							|| { Restore_Threat_Feed_Selection; return 1; }
					else
						Write_Threat_Feed_Result "$feedresult" failed "$feedresultchecked" 0 \
							|| { Restore_Threat_Feed_Selection; return 1; }
					fi
				fi
			;;
			esac
		done < "$feedcountmetadata"
		if [ "$feedrebuild" = "1" ]; then
			rm -f "$feedcounts" "$malwaretmp"
			Build_Malware_Restore "$feedmanifest" "$malwaretmp" "$feedcounts" "$feedreusedcounts"
			buildstatus="$?"
			Join_Threat_Feed_Counts "$feedcounts" "$feedmetadata" "$feedcountmetadata" \
				|| { Restore_Threat_Feed_Selection; return 1; }
		fi
	fi

	feedfailed="0"
	feeddegraded="0"
	feedfailedsource=""
	feedcachedsources=""
	while IFS="$feedtab" read -r list url selection _feedbound _feedoldsuccess _feedoldcount _feedoldhash _feedoldchanged feedentries; do
		[ "$selection" = "enabled" ] || continue
		feedresult="$TMP_DIR/feed.${list}.result"
		Read_Threat_Feed_Result "$feedresult" || { Restore_Threat_Feed_Selection; return 1; }
		case "$feedentries" in ""|0|*[!0-9]*)
			feedstate="failed"
			Write_Threat_Feed_Result "$feedresult" failed "$feedchecked" 0 || { Restore_Threat_Feed_Selection; return 1; }
		;; esac
		case "$feedstate" in
			cached)
				feeddegraded="1"
				feedcachedsources="${feedcachedsources:+$feedcachedsources }$list"
			;;
			current) ;;
			*)
				feedfailed="1"
				[ -n "$feedfailedsource" ] || feedfailedsource="$list"
			;;
		esac
	done < "$feedcountmetadata"
	return 0
}

Build_Malware_Update() {
Display_Message "[i] Preparing Malware Sources"
filterout="$TMP_DIR/shared-Skynet-whitelist"
feedmanifest="$TMP_DIR/skynet.sources"
feedfilterbackup="$TMP_DIR/shared-Skynet-whitelist.old"
feedfilterpublished="0"
feedfilterhadold="0"
cp -f "$feedselectioncandidate" "$feedmanifest" || return 1
if ! feedinvalid="$(Validate_Threat_Feed_Selection "$feedmanifest" "$excludelists")"; then
	rm -f "$filterout" "$feedmanifest"
	echo "[*] Malware Source Not Found: $feedinvalid"
	echo
	return 2
fi
awk -F '\t' '$3 == "enabled" { print $2 }' "$feedmanifest" > "$filterout" \
	|| { echo "[*] Failed To Build Malware Source List"; return 1; }
if [ ! -s "$filterout" ]; then
	rm -f "$filterout" "$feedmanifest"
	echo "[*] At Least One Malware Source Must Remain Enabled"
	echo
	return 2
fi
if [ -s /jffs/addons/shared-whitelists/shared-Skynet-whitelist ]; then
	cp -f /jffs/addons/shared-whitelists/shared-Skynet-whitelist "$feedfilterbackup" || return 1
	feedfilterhadold="1"
fi
filterpublishtmp="/jffs/addons/shared-whitelists/shared-Skynet-whitelist.tmp.$$"
if ! cp -f "$filterout" "$filterpublishtmp" || ! mv -f "$filterpublishtmp" /jffs/addons/shared-whitelists/shared-Skynet-whitelist; then
	rm -f "$filterpublishtmp"
	echo "[*] Failed To Publish Malware Source List"
	echo
	return 1
fi
feedfilterpublished="1"
Display_Result
Display_Message "[i] Refreshing Whitelists"
	Whitelist_Shared || { Restore_Threat_Feed_Selection; return 1; }
	Whitelist_VPN
	Whitelist_CDN || cdnstatus="1"
	Display_Result
case "$cdnresult" in
	current) printf '%-35s |\n' "[i] CDN Whitelist Up To Date" ;;
	source) printf '%-35s | %s\n' "[!] CDN Source Unavailable" "($cdnfailedsource) - Existing Entries Retained" ;;
	apply) printf '%-35s | %s\n' "[!] CDN Whitelist Apply Failed" "Existing Entries Retained" ;;
esac
Display_Message "[i] Start Blacklist Consolidation"
echo

if ! mkdir -p "${skynetloc}/lists" || [ ! -w "${skynetloc}/lists" ]; then
	Restore_Threat_Feed_Selection
	echo "[*] Unable To Access Malware List Directory - Stopping Banmalware"
	echo
	return 1
fi

# Phase 1: fetch each source while retaining validated URL-bound caches.
listmanifest="${skynetloc}/lists/.manifest"
feedchecked="$(date +%s)"
feedtab="$(printf '\t')"
feedmetadata="$TMP_DIR/feed-metadata"
feedcountmetadata="$TMP_DIR/feed-count-metadata"
feedreusedcounts="$TMP_DIR/feed-reused-counts"
Join_Threat_Feed_Metadata "$feedmanifest" "$feedmetadata" \
	|| { Restore_Threat_Feed_Selection; return 1; }
true > "$feedreusedcounts" || { Restore_Threat_Feed_Selection; return 1; }
Fetch_Threat_Feed_Sources || { Restore_Threat_Feed_Selection; echo "[*] Unable To Complete Malware Source Downloads"; return 1; }

Consolidate_Threat_Feed_Sources || return 1

# Phase 3: publish cache ownership and source health only after every worker
# and the consolidation parser have completed.
listmanifesttmp="${listmanifest}.tmp.$$"
true > "$listmanifesttmp" || { Restore_Threat_Feed_Selection; echo "[*] Unable To Save Malware Cache Manifest"; echo; return 1; }
while IFS="$feedtab" read -r list url selection feedbound _feedoldsuccess _feedoldcount _feedoldhash _feedoldchanged feedentries; do
	feedstate="excluded"
	if [ "$selection" = "enabled" ]; then
		Read_Threat_Feed_Result "$TMP_DIR/feed.${list}.result" \
			|| { rm -f "$listmanifesttmp"; Restore_Threat_Feed_Selection; return 1; }
	fi
	feedbind="0"
	case "$selection:$feedstate:$feedentries" in
		enabled:current:[1-9]*|enabled:cached:[1-9]*) feedbind="1" ;;
		excluded:excluded:[1-9]*)
			if [ -s "${skynetloc}/lists/$list" ] && [ "$feedbound" = "1" ]; then
				feedbind="1"
			fi
		;;
	esac
	if [ "$feedbind" = "1" ]; then
		printf '%s %s\n' "$url" "$list" >> "$listmanifesttmp" \
			|| { rm -f "$listmanifesttmp"; Restore_Threat_Feed_Selection; return 1; }
	fi
done < "$feedcountmetadata"
mv -f "$listmanifesttmp" "$listmanifest" || { Restore_Threat_Feed_Selection; echo "[*] Unable To Publish Malware Cache Manifest"; echo; return 1; }
Publish_Threat_Feed_Status "$feedmanifest" "$feedcounts" || { Restore_Threat_Feed_Selection; echo "[*] Unable To Publish Malware Source Status"; echo; return 1; }


if [ "$feedfailed" = "1" ] || [ "$buildstatus" != "0" ]; then
	Restore_Threat_Feed_Selection
	echo "[✘] No Valid Cached Copy For Malware Source ($feedfailedsource)"
	echo "[*] Existing Blacklist Retained"
	echo
	return 1
fi
if [ "$feeddegraded" = "1" ]; then
	printf '%-35s | %s\n' "[!] Cached Malware Sources Retained" "($feedcachedsources)"
fi
}

Restore_Malware_Blacklist() {
	# Never persist the current sets after a failed live rollback. Restore the
	# original offline snapshot directly and retain it for recovery on any error.
	malwarerestorestatus="0"
	Apply_Blacklist_File "$malwareipsetbackup" >/dev/null 2>&1 || malwarerestorestatus="1"
	if ! cmp -s "$malwareipsetbackup" "$skynetipset"; then
		saveipsettmp="${skynetipset}.tmp.$$"
		if ! cp -f "$malwareipsetbackup" "$saveipsettmp" || ! chmod 600 "$saveipsettmp" \
			|| ! mv -f "$saveipsettmp" "$skynetipset"; then malwarerestorestatus="1"; fi
	fi
	if [ "$malwarerestorestatus" != "0" ]; then
		malwarerollbackpreserve="1"
		Log error -s "Failed To Restore Malware Blacklist - Recovery Snapshot Retained ($malwareipsetbackup)"
	fi
	return "$malwarerestorestatus"
}

Apply_Malware_Update() {
# Build beside the persisted IPSet file and apply it to temporary sets first.
# The live and saved blacklist remain untouched unless the complete restore
# succeeds.
malwareipsettmp="$TMP_DIR/skynet-malware-candidate"
malwareipsetbackup="$TMP_DIR/skynet-blacklist-previous"
if ! cp -f "$skynetipset" "$malwareipsetbackup"; then
	Restore_Threat_Feed_Selection
	return 1
fi
if [ "$malwareunchanged" != "1" ] && {
	! sed '\~comment \"BanMalware: ~d' "$skynetipset" > "$malwareipsettmp" \
	|| ! cat "$malwaretmp" >> "$malwareipsettmp" || [ ! -s "$malwareipsettmp" ]; }; then
	Restore_Threat_Feed_Selection
	echo "[✘] Unable To Build New Blacklist - Existing Entries Retained"
	echo
	return 1
fi
printf "%-35s | " "[i] Finish Blacklist Consolidation"
Display_Result
if [ "$malwareunchanged" = "1" ]; then
	printf '%-35s |\n' "[i] Malware Policy Unchanged"
else
	Display_Message "[i] Applying New Blacklist"
	if Apply_Blacklist_File "$malwareipsettmp"; then
		Display_Result
	else
		result="$(Red "[$(($(date +%s) - btime))s]")"
		printf '%-8s\n' "$result"
		printf '%-35s\n' "[✘] Unable To Apply New Blacklist - Existing Entries Retained"
		Restore_Threat_Feed_Selection
		echo
		return 1
	fi
fi
Display_Message "[i] Refreshing AiProtect Bans"
if Refresh_AiProtect; then
	Display_Result
else
	result="$(Red "[$(($(date +%s) - btime))s]")"
	printf '%-8s\n' "$result"
	Restore_Malware_Blacklist
	malwarerollbackstatus="$?"
	Restore_Threat_Feed_Selection
	if [ "$malwarerollbackstatus" = "0" ]; then
		echo "[✘] Unable To Refresh AiProtect Bans - Existing Blacklist Restored"
	else
		echo "[✘] Unable To Refresh AiProtect Bans - Blacklist Recovery Required"
	fi
	echo
	return 1
fi
Display_Message "[i] Saving Changes"
forcebanmalwareupdate="disabled"
banmalwarelastupdated="$(date +%s)"
Update_Block_Counts
if Save_IPSets && Publish_Managed_Feed_Selection && Write_Config; then
	feedselectiontransactionactive="0"
	nocfg="1"
	Display_Result
else
	result="$(Red "[$(($(date +%s) - btime))s]")"
	printf '%-8s\n' "$result"
	Restore_Malware_Blacklist
	malwarerollbackstatus="$?"
	Restore_Threat_Feed_Selection
	Restore_Managed_Feed_Selection || Log error -s "Failed To Restore Malware Source Selection"
	if [ "$malwarerollbackstatus" = "0" ]; then
		echo "[✘] Unable To Save Malware Update - Existing Blacklist Restored"
	else
		echo "[✘] Unable To Save Malware Update - Blacklist Recovery Required"
	fi
	echo
	return 1
fi
Publish_Threat_Feed_Signature || Log error -s "Malware Policy Saved But Source Signature Could Not Be Published"
Prune_Threat_Feed_Caches || Log error -s "Unable To Remove Obsolete Malware Cache"
echo
echo "[i] For Whitelisting Assistance -"
echo "[i] https://www.snbforums.com/threads/release-skynet-router-firewall-security-enhancements.16798/#post-115872"
}

Dispatch_BanMalware() {
	case "$2" in
		status)
			[ "$#" -eq "2" ] || { echo "[*] Usage: firewall banmalware status"; echo; return 2; }
			Print_Threat_Feed_Status
			echo
			nolog="2"
			nocfg="1"
			return 0
		;;
		sources)
			[ "$#" -eq "2" ] || { echo "[*] Usage: firewall banmalware sources"; echo; return 2; }
			Print_Threat_Feed_Sources
			echo
			nolog="2"
			nocfg="1"
			return 0
		;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	Require_Rule_Registry
	Require_Time
	Prepare_Malware_Update "$@"
	malwarestatus="$?"
	[ "$malwarestatus" = "0" ] || exit "$malwarestatus"
	Purge_Logs
	Build_Malware_Update
	malwarestatus="$?"
	if [ "$malwarestatus" != "0" ]; then
		Restore_Managed_Feed_Selection || Log error -s "Failed To Restore Malware Source Selection"
		Queue_Action failed feeds update malware sources "Malware blacklist" "Source preparation failed" || true
		exit "$malwarestatus"
	fi
	if ! Apply_Malware_Update; then
		Restore_Managed_Feed_Selection || Log error -s "Failed To Restore Malware Source Selection"
		Queue_Action failed feeds update malware sources "Malware blacklist" "Blacklist apply failed" || true
		exit 1
	fi
	if [ "$feeddegraded" = "1" ]; then malwareactionresult="degraded"; else malwareactionresult="success"; fi
	malwareactionsummary="$(Build_Threat_Feed_Action_Summary)" || malwareactionsummary="Malware blacklist"
	Queue_Action "$malwareactionresult" feeds update malware sources "$malwareactionsummary" "${feedcachedsources:+Cached: $feedcachedsources}" \
		|| Log error -s "Failed To Queue Malware Update"
}

Dispatch_Whitelist() {
	Check_Lock "$@" || return 1
	Require_Running
	Require_Rule_Registry
	case "$2" in ip|range|domain|asn|refresh) Require_Time ;; esac
	Purge_Logs
	case "$2" in
		ip|range)
			whitelistentrytype="$2"
			shift 2
			Parse_IPSet_Entry_Arguments "$whitelistentrytype" 242 "$@" || { echo "[*] $parsederror"; echo; exit 2; }
			Require_Time
			whitelistlist="$parsedentries"
			desc="$parsedcomment"
			echo "[i] Whitelisting $whitelistlist"
			Apply_Registered_Manual_Rules add whitelist "$whitelistentrytype" "$desc" "$whitelistlist" || { echo; exit 1; }
			if [ "$rulestagechanged" -gt "0" ]; then
				Queue_Action success rules add whitelist "$whitelistentrytype" "$whitelistlist" "$desc" || Log error -s "Failed To Queue Rule Action"
			fi
			return 0
		;;
		domain)
			Require_Time
			Require_Connection
			shift 2
			[ "$#" -gt "0" ] || { echo "[*] Domain Field Can't Be Empty"; echo; exit 2; }
			domainbatchlist=""
			for domaininput in "$@"; do
				domainvalue="$(Normalize_Domain "$domaininput")" || { echo "[*] $domaininput Is Not A Valid Domain"; echo; exit 2; }
				case " $domainbatchlist " in *" $domainvalue "*) ;; *) domainbatchlist="${domainbatchlist}${domainbatchlist:+ }$domainvalue" ;; esac
			done
			Stage_Rule_Registry add whitelist domain "$domainbatchlist" "" || { echo "[*] Failed To Stage Domain Rules"; echo; exit 1; }
			echo "[i] Adding $domainbatchlist To Whitelist"
			Update_Domain_Rules "$rulestagefile" required || { echo "[*] Unable To Resolve Domain Rules - Existing Rules Retained"; echo; exit 1; }
			Queue_Action success rules add whitelist domain "$domainbatchlist" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		vpn)
			echo "[i] Updating VPN Whitelist"
			Whitelist_VPN || { echo "[*] Failed To Update VPN Whitelist"; echo; exit 1; }
		;;
		asn)
			Require_Time
			Require_Connection
			shift 2
			asnlist="$(Normalize_ASN_Arguments "$@")" || { echo "[*] ASN Values Must Use AS Followed By Up To Six Digits"; echo; exit 2; }
			echo "[i] Adding $asnlist To Whitelist"
			Apply_Registered_ASN_Rules add whitelist "$asnlist"
			asnstatus="$?"
			if [ "$asnstatus" != "0" ]; then
				if [ "$asnstatus" = "2" ]; then echo "[*] An ASN Range Is Already Owned By Another Rule"; else echo "[*] Failed To Download Or Apply $asnlist"; fi
				echo
				exit "$asnstatus"
			fi
			Queue_Action success rules add whitelist asn "$asnlist" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		remove)
			case "$3" in
				domain)
					shift 3
					[ "$#" -gt "0" ] || { echo "[*] Domain Field Can't Be Empty"; echo; exit 2; }
					domainlist=""
					for domaininput in "$@"; do
						domain="$(Normalize_Domain "$domaininput")" || { echo "[*] $domaininput Is Not A Valid Domain"; echo; exit 2; }
						case " $domainlist " in *" $domain "*) continue ;; esac
						domainlist="${domainlist}${domainlist:+ }$domain"
					done
					Stage_Rule_Registry remove whitelist domain "$domainlist" ""
					domainstatus="$?"
					if [ "$domainstatus" = "2" ]; then echo "[*] Domain Rule Not Found"; echo; exit 2; fi
					[ "$domainstatus" = "0" ] || { echo "[*] Failed To Stage Domain Rules"; echo; exit 1; }
					echo "[i] Removing $domainlist From Whitelist"
					Update_Domain_Rules "$rulestagefile" cached || { echo "[*] Failed To Update Domain Rules - Existing Rules Retained"; echo; exit 1; }
					Queue_Action success rules remove whitelist domain "$domainlist" "" || Log error -s "Failed To Queue Rule Action"
					return 0
				;;
				asn)
					shift 3
					asnlist="$(Normalize_ASN_Arguments "$@")" || { echo "[*] ASN Values Must Use AS Followed By Up To Six Digits"; echo; exit 2; }
					echo "[i] Removing $asnlist From Whitelist"
					Apply_Registered_ASN_Rules remove whitelist "$asnlist"
					asnstatus="$?"
					if [ "$asnstatus" = "2" ]; then echo "[*] ASN Rule Not Found"; echo; exit 2; fi
					[ "$asnstatus" = "0" ] || { echo; exit 1; }
					Queue_Action success rules remove whitelist asn "$asnlist" "" || Log error -s "Failed To Queue Rule Action"
					return 0
				;;
				entry)
					if ! echo "$4" | Is_IPRange; then echo "[*] $4 Is Not A Valid IP/Range"; echo; exit 2; fi
					whitelistentry="$(Normalize_IPSet_Entry any "$4")" || return 2
					echo "[i] Removing $whitelistentry From Whitelist"
					Apply_Registered_Address_Rules remove whitelist "$whitelistentry" ""
					whiteliststatus="$?"
					if [ "$whiteliststatus" = "2" ]; then echo "[*] Manual Whitelist Rule Not Found"; echo; exit 2; fi
					[ "$whiteliststatus" = "0" ] || { echo; exit 1; }
					if printf '%s\n' "$whitelistentry" | Is_Range; then whitelisttype="range"; else whitelisttype="ip"; fi
					Queue_Action success rules remove whitelist "$whitelisttype" "$whitelistentry" "" || Log error -s "Failed To Queue Rule Action"
					return 0
				;;
				comment)
					[ "$#" -eq "4" ] && [ -n "$4" ] || { echo "[*] Syntax: firewall whitelist remove comment \"text\""; echo; exit 2; }
					echo "[i] Removing All Entries With Comment Matching \"$4\" From Whitelist"
					Remove_Registered_Comment_Rules whitelist "$4"
					whitelistcommentstatus="$?"
					[ "$whitelistcommentstatus" != "2" ] || { echo "[*] No Manual Whitelist Comments Matched"; echo; exit 2; }
					[ "$whitelistcommentstatus" = "0" ] || { echo; exit 1; }
					Queue_Action success rules remove whitelist comment "$registeredcommententries" "$4" || Log error -s "Failed To Queue Rule Action"
					return 0
				;;
				all)
					Require_Connection
					echo "[i] Removing User Whitelist Rules"
					Clear_Registered_Rules whitelist || { echo "[*] Failed To Clear Whitelist - Existing Rules Retained"; echo; exit 1; }
					Queue_Action success rules remove whitelist all "all user whitelist rules" "" || Log error -s "Failed To Queue Rule Action"
					return 0
				;;
				*)
					Command_Not_Recognized
				;;
			esac
		;;
		refresh)
			Require_Connection
			echo "[i] Refreshing Shared Whitelist Files"
			Whitelist_Shared || { echo "[*] Failed To Refresh Shared Whitelist"; echo; exit 1; }
			Whitelist_CDN || { echo "[*] Failed To Refresh CDN Whitelist"; echo; exit 1; }
			Whitelist_VPN || { echo "[*] Failed To Refresh VPN Whitelist"; echo; exit 1; }
			Update_Domain_Rules "$skynetrules" refresh || { echo "[*] Failed To Refresh Domain Rules - Existing Rules Retained"; echo; exit 1; }
			Require_Save_IPSets
			Queue_Action success rules refresh all whitelist "whitelist sources" "" || Log error -s "Failed To Queue Rule Action"
			return 0
		;;
		view)
			case "$3" in
				ips)
					awk -F '\t' '$1 == "R2" && $3 == "whitelist" && ($4 == "ip" || $4 == "range") {print $5 " " substr($6, 2)}' "$skynetrules"
				;;
				domains)
					awk -F '\t' '$1 == "R2" && $3 == "whitelist" && $4 == "domain" {print $5}' "$skynetrules"
				;;
				asns)
					awk -F '\t' '$1 == "R2" && $3 == "whitelist" && $4 == "asn" {print $2 " " $5 " " substr($6, 2)}' "$skynetrules"
				;;
				imported)
					awk -F '\t' '$1 == "R2" && $3 == "whitelist" && $4 == "import" {print $2 " " $5 " " substr($6, 2)}' "$skynetrules"
				;;
				*)
					sed '\~add Skynet-Whitelist ~!d;s~add Skynet-Whitelist ~~' "$skynetipset"
					ipset save Skynet-SharedWhitelist | sed '\~^add Skynet-SharedWhitelist ~!d;s~^add Skynet-SharedWhitelist ~~'
				;;
			esac
			echo
			nocfg="1"
			nolog="2"
			return 0
		;;
		*)
			Command_Not_Recognized
		;;
	esac
	echo "[i] Saving Changes"
	Require_Save_IPSets
}

Dispatch_Import() {
	case "$2" in
		blacklist) importtarget="ban" ;;
		whitelist) importtarget="whitelist" ;;
		*) Command_Not_Recognized ;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	Purge_Logs
	if [ -n "$4" ]; then
		if ! Validate_IPSet_Comment "$4" 242; then echo "[*] Comment Contains Invalid Characters Or Is Too Long"; echo; exit 2; fi
		importdesc="$4"
	else
		importdesc="Imported List"
	fi
	importinput="$TMP_DIR/import-input.$$"
	importentries="$TMP_DIR/import-entries.$$"
	if [ -f "$3" ]; then
		echo "[i] Local Custom List Detected: $3"
		importinput="$3"
	elif [ -n "$3" ]; then
		echo "[i] Remote Custom List Detected: $3"
		Require_Connection
		Curl_Fetch -o "$importinput" "$3" || { echo "[*] Download Error Detected - Stopping Import"; echo; exit 1; }
	else
		echo "[*] URL/File Field Can't Be Empty - Please Try Again"
		echo; exit 2
	fi
	echo "[i] Processing List"
	Normalize_Public_IPList "$importinput" "$importentries" "" import
	importstatus="$?"
	if [ "$importstatus" != "0" ]; then
		if [ "$importstatus" = "2" ]; then
			echo "[*] Import Failed - Check File And Inline Comments (242 Bytes Max, No Control Characters)"
		else
			echo "[*] Import Processing Failed - Previous Rules Retained (Check Memory And Storage)"
		fi
		echo; exit "$importstatus"
	fi
	if [ ! -s "$importentries" ]; then echo "[*] No Public IPs Detected - Stopping Import"; echo; exit 1; fi
	echo "[i] Adding IPs To $2"
	Apply_Registered_Import "$importtarget" "$3" "$importdesc" "$importentries" \
		|| { echo "[*] Failed To Apply Import - Previous Entries Retained"; echo; exit 1; }
	importcount="$(wc -l < "$importentries" | tr -d ' ')"
	rm -f "$importentries" "$TMP_DIR/import-input.$$"
	nocfg="1"
	Queue_Action success rules add "$importtarget" import "$3" "$importdesc ($importcount entries)" || Log error -s "Failed To Queue Import Action"
}

Dispatch_Save() {
	Check_Lock "$@" || return 1
	if ! Check_IPSets || ! Check_IPTables; then
		Log error -s "Rule Integrity Violation - Restarting Firewall [ ${fail}]"
		unset fail
		restartfirewall="1"
		nolog="2"
	else
		Whitelist_Blocked_Private_IPs || return 1
		Refresh_History
		echo "[i] Saving Changes"
		Require_Save_IPSets
		Enforce_Secure_Mode || return 1
	fi
}

Prune_Expired_Rules() {
	Time_Is_Ready || return 0
	ruleprunenow="$(date +%s)"
	# Read-only probe avoids creating a USB staging file when no deadline is due.
	[ -r "$skynetrules" ] || return 1
	awk -F '\t' -v now="$ruleprunenow" '
		$1 == "R2" && $9 > 0 && $9 <= now { expired = 1; exit }
		END { exit expired ? 0 : 3 }' "$skynetrules"
	ruleprunestatus="$?"
	[ "$ruleprunestatus" != "3" ] || return 0
	[ "$ruleprunestatus" = "0" ] || return 1
	ruleprunefile="${skynetrules}.tmp.$$"
	rulestagefile="$ruleprunefile"
	rulepruneexpired="$TMP_DIR/expired-rules.$$"
	: > "$rulepruneexpired" || return 1
	# Kernel timeouts enforce deadlines independently. Record detected expiry
	# only after pruning commits, with the original deadline in the details.
	awk -F '\t' -v now="$ruleprunenow" -v expired="$rulepruneexpired" '
		$1 == "R2" && $9 > 0 && $9 <= now {
			if ($3 == "ban" && $7 == "enabled") print $4 "\t" $5 "\t" $9 > expired
			changed = 1; next
		}
		{print}
		END {exit changed ? 0 : 3}' "$skynetrules" > "$ruleprunefile"
	ruleprunestatus="$?"
	if [ "$ruleprunestatus" = "3" ]; then rm -f "$ruleprunefile" "$rulepruneexpired"; return 0; fi
	if [ "$ruleprunestatus" != "0" ] || ! Validate_Rule_Registry "$ruleprunefile" \
		|| ! { : > "$MAINTENANCE_WEBUI_PENDING" && chmod 600 "$MAINTENANCE_WEBUI_PENDING"; } \
		|| ! Apply_Rule_Registry_Candidate "$ruleprunefile"; then
		rm -f "$ruleprunefile" "$rulepruneexpired"
		return 1
	fi
	while IFS="$(printf '\t')" read -r ruleprunetype ruleprunevalue ruleprunedeadline; do
		Queue_Action success rules expire ban "$ruleprunetype" "$ruleprunevalue" \
			"Expired $(Format_Threat_Feed_Time "$ruleprunedeadline"); detected during maintenance" \
			|| Log error -s "Failed To Queue Temporary Ban Expiry ($ruleprunevalue)"
	done < "$rulepruneexpired"
	rm -f "$rulepruneexpired"
	# Keep committed expiry records even if a later maintenance check fails.
	Record_Actions
}

Dispatch_Persist() {
	nolog="2"
	nocfg="1"
	Wait_For_Lock "$@" || return 1
	if Time_Is_Ready; then Archive_Block_Logs || Log info -s "History Collection Deferred - Source Logs Retained"; fi
	Save_IPSets || return 1
}

Dispatch_Collect() {
	# Collection has its own quiet entry point: no command summary, charts,
	# firewall integrity scan, configuration write or whole-history pruning.
	[ "$#" -eq 1 ] || return 2
	[ ! -L "$LOCK_FILE" ] && { [ ! -e "$LOCK_FILE" ] || [ -f "$LOCK_FILE" ]; } || return 1
	exec 9<>"$LOCK_FILE"
	chmod 600 "$LOCK_FILE" || { exec 9>&-; return 1; }
	# Do not queue background collectors behind an update or another command.
	if ! flock -n 9; then exec 9>&-; return 0; fi
	printf '%s|%s|%s\n' "$0 collect" "$$" "$(date +%s)" > "$LOCK_FILE" || { exec 9>&-; return 1; }
	state_lock_held="1"
	Load_Config || return 1
	Is_Enabled "$logmode" && Time_Is_Ready || return 0
	[ -f "$STARTUP_READY" ] && [ ! -f "$STARTUP_PENDING" ] && ! V8_Upgrade_Pending || return 0
	Archive_Block_Logs || { Log error "Scheduled Packet Collection Failed - Source Logs Retained"; return 1; }
}

Dispatch_Maintenance() {
	nolog="2"
	nocfg="1"
	Wait_For_Lock "$@" || return 1
	# Reload settings after acquiring the lock.
	Load_Config || { Record_Maintenance_Status failed configuration; return 1; }
	Load_Cron countries || Log error -s "Failed To Update Country Refresh Schedule"
	maintenancehistoryfailure=""
	if Time_Is_Ready; then
		if Time_Dependent_State_Pending; then
			if ! { : > "$MAINTENANCE_WEBUI_PENDING"; } || ! chmod 600 "$MAINTENANCE_WEBUI_PENDING"; then
				Record_Maintenance_Status failed webui; return 1
			fi
			Activate_Time_Dependent_State || { Record_Maintenance_Status failed activation; return 1; }
		fi
		Archive_Block_Logs || maintenancehistoryfailure="archival"
		Enforce_Log_Limit || maintenancehistoryfailure="${maintenancehistoryfailure:-log-limit}"
		Prune_Expired_Rules || { Record_Maintenance_Status failed rule-prune; return 1; }
	fi
	Enforce_Secure_Mode || { Record_Maintenance_Status failed secure-mode; return 1; }
	if ! Check_IPSets; then
		echo "[*] IPSet Integrity Check Failed ($fail)"
		Record_Maintenance_Status failed ipset
		return 1
	fi
	Reconcile_Firewall_Rules || { Record_Maintenance_Status failed firewall; return 1; }
	if [ -f "$DURABLE_PENDING" ]; then Save_IPSets || { Record_Maintenance_Status failed persistence; return 1; }; fi
	# Retain the RAM marker across failures after a committed rule or time-state
	# change. A later run retries presentation without repeating the policy change.
	if [ -f "$MAINTENANCE_WEBUI_PENDING" ]; then
		maintenancewebuistatus="0"
		Load_Cron collect || maintenancewebuistatus="1"
		if Is_Enabled "$displaywebui"; then Install_WebUI_Page || maintenancewebuistatus="1"
		else Uninstall_WebUI_Page || maintenancewebuistatus="1"; fi
		Generate_WebUI_Settings || maintenancewebuistatus="1"
		if [ "$maintenancewebuistatus" = "0" ]; then rm -f "$MAINTENANCE_WEBUI_PENDING" || maintenancewebuistatus="1"; fi
		if [ "$maintenancewebuistatus" != "0" ]; then
			Record_Maintenance_Status degraded webui
			return 0
		fi
	fi
	if [ -n "$maintenancehistoryfailure" ]; then Record_Maintenance_Status degraded "$maintenancehistoryfailure"
	elif Time_Is_Ready; then Record_Maintenance_Status success complete
	else Record_Maintenance_Status degraded time-pending; fi
}

Ensure_Startup_Stats() {
	# Existing charts survive reloads. A failed first publication can be retried
	# independently; optional history/statistics must not fail firewall startup.
	[ -f "${skynetloc}/webui/stats.js" ] && return 0
	Time_Is_Ready || return 0
	Is_Enabled "$displaywebui" && Is_Enabled "$logmode" || return 0
	Wait_For_Lock start || return 0
	[ -f "${skynetloc}/webui/stats.js" ] && return 0
	# Fresh installs and v8 upgrades need their history initialized/imported before
	# the first chart build. Generate_Stats deliberately only reads ready history.
	History_Ready || Archive_Block_Logs || return 0
	Generate_Stats || true
}

Confirm_Firewall_Ready() {
	[ "${firewallconfirmed:-0}" != "1" ] || return 0
	Check_IPSets || { Log error -s "Firewall-Start IPSet Verification Failed (${fail% })"; return 1; }
	Check_IPTables || { Log error -s "Firewall-Start Firewall Rule Verification Failed (${fail% })"; return 1; }
	if ! printf '%s.%s\n' "$(Uptime_Seconds)" "$$" > "$TMP_DIR/firewall.ready" \
		|| ! chmod 600 "$TMP_DIR/firewall.ready" || ! mv -f "$TMP_DIR/firewall.ready" "$FIREWALL_READY"; then
		Log error -s "Firewall-Start Failed To Publish Protection Readiness"
		return 1
	fi
	firewallconfirmed="1"
}

Ensure_Startup_Runtime() {
	# Volatile completion state is published only after all per-boot integration
	# succeeds. Retrying this phase must not reload an already active policy.
	if [ -f "$STARTUP_READY" ] && [ "$1" != "1" ] && [ ! -f "$MAINTENANCE_WEBUI_PENDING" ]; then return 0; fi
	if ! Wait_For_Lock start; then
		[ -f "$STARTUP_READY" ] || return 1
		Defer_WebUI_Refresh
		return 0
	fi
	if [ -f "$STARTUP_READY" ]; then
		if [ "$1" = "1" ] || [ -f "$MAINTENANCE_WEBUI_PENDING" ]; then Generate_WebUI_Settings || Defer_WebUI_Refresh; fi
		return 0
	fi
	Maintain_Script_Hooks firewall-start services-stop service-event post-mount unmount \
		|| { Log error -s "Failed To Maintain Script Hooks"; return 1; }
	Unload_Cron save banmalware autoupdate checkupdate || return 1
	case "$banmalwareupdate" in
		daily) Load_Cron banmalwaredaily || return 1 ;;
		weekly) Load_Cron banmalwareweekly || return 1 ;;
	esac
	if Is_Enabled "$autoupdate"; then Load_Cron autoupdate || return 1
	else Load_Cron checkupdate || return 1; fi
	Load_Cron maintenance collect rules || { Log error -s "Firewall-Start Failed To Schedule Maintenance, History Collection Or Rule Refresh"; return 1; }
	Load_Cron countries || Log error -s "Failed To Update Country Refresh Schedule"
	if [ -n "$countrylist" ] && [ ! -s "$skynetloc/lists/countries/.manifest" ]; then startupcountryrefresh="1"; fi
	startupwebuistatus="0"
	if Is_Enabled "$displaywebui"; then
		Install_WebUI_Page || startupwebuistatus="1"
	else
		Uninstall_WebUI_Page || startupwebuistatus="1"
	fi
	Generate_WebUI_Settings || startupwebuistatus="1"
	[ "$startupwebuistatus" = "0" ] || Defer_WebUI_Refresh
	: > "$STARTUP_READY" && chmod 600 "$STARTUP_READY" || return 1
}

Defer_WebUI_Refresh() {
	if ! : > "$MAINTENANCE_WEBUI_PENDING" || ! chmod 600 "$MAINTENANCE_WEBUI_PENDING"; then
		Log error -s "Failed To Queue WebUI Refresh"
	fi
	Log info -s "WebUI Refresh Deferred - Protection Active"
	return 0
}

Restore_Startup_Policy() {
	# Caller holds the state lock. Rebuild from durable local data without waiting
	# for time, downloading sources or releasing ownership before verification.
	: > "$STARTUP_PENDING" && chmod 600 "$STARTUP_PENDING" || return 1
	rm -f "$STARTUP_READY" || return 1
	startupsource="$skynetipset"
	if V8_Upgrade_Pending; then
		Prepare_V8_Upgrade || { Log error -s "Failed To Migrate v8 Data"; return 1; }
		startupsource="$TMP_DIR/v8-base.ipset"
	else
		Validate_Rule_Registry "$skynetrules" || { Log error -s "Invalid Or Missing v9 Rule Registry"; return 1; }
	fi
	# Some Merlin kernels provide the set match without a loadable xt_set module.
	grep -qxF set /proc/net/ip_tables_matches || modprobe xt_set \
		|| { Log error -s "Failed To Load Firewall IPSet Match Module"; return 1; }
	Ensure_IPSet_Topology || { Log error -s "Failed To Create IPSet Topology"; return 1; }
	if [ -f "$skynetipset" ]; then
		startuprestore="$TMP_DIR/startup-entries.$$"
		if ! awk '$1 == "add"' "$startupsource" > "$startuprestore" \
			|| ! ipset restore -! -f "$startuprestore"; then
			rm -f "$startuprestore"
			Log error -s "Failed To Restore Saved IPSet Data"
			return 1
		fi
		rm -f "$startuprestore"
	else
		: > "$skynetipset" && chmod 600 "$skynetipset" || return 1
	fi
	startuprestoretime="0"
	if Time_Is_Ready; then startuprestoretime="1"
	else Mark_Time_Dependent_State_Pending || return 1; fi
	Whitelist_Extra || { Log error -s "Failed To Prepare Shared Whitelist"; return 1; }
	Apply_Rule_Registry_Candidate "$skynetrules" startup || { Log error -s "Failed To Compile User Rules"; return 1; }
	Update_Domain_Rules "$skynetrules" startup || { Log error -s "Failed To Restore Cached Domain Rules"; return 1; }
	Whitelist_Blocked_Private_IPs || { Log error -s "Failed To Whitelist Private Networks"; return 1; }
	Whitelist_VPN || { Log error -s "Failed To Restore VPN Whitelist"; return 1; }
	Whitelist_Shared || { Log error -s "Failed To Restore Shared Whitelist"; return 1; }
	Save_IPSets || { Log error -s "Failed To Persist Restored Base State"; return 1; }
	Reconcile_Firewall_Rules || return 1
	Check_IPSets || { Log error -s "Restored IPSet Integrity Check Failed ($fail)"; return 1; }
	Revalidate_IOT_Connections || return 1
	if [ "$startuprestoretime" = "1" ] && Time_Is_Ready; then rm -f "$TIME_PENDING" || return 1; fi
	# Rule compilation suppresses the command footer's config write. Commit the
	# migration marker only after the restored policy has passed verification.
	if [ -n "$upgradefrom" ] || [ "$configchanged" = "1" ]; then
		startupupgradefrom="$upgradefrom"
		upgradefrom=""
		if ! Write_Config; then
			upgradefrom="$startupupgradefrom"
			Log error -s "Failed To Commit Startup Configuration"
			return 1
		fi
		unset startupupgradefrom configchanged
	fi
	unset startupsource
	rm -f "$STARTUP_PENDING"
}

Dispatch_Start() {
	# Most firewall-start events need only restore Skynet rules after Merlin has
	# rebuilt its base firewall. The complete initialization path is entered only
	# when persistent sets or the R2 registry are unavailable.
	startupsettingspending="0"
	if [ ! -f "$STARTUP_PENDING" ] && Check_IPSets && Validate_Rule_Registry "$skynetrules" && ! V8_Upgrade_Pending; then
		if Time_Is_Ready && Time_Dependent_State_Pending; then
			Wait_For_Lock "$@" || return 1
			if Time_Dependent_State_Pending; then
				Activate_Time_Dependent_State || { Log error -s "Failed To Activate Time-Dependent Rules"; echo; return 1; }
				startupsettingspending="1"
			else
				Reconcile_Firewall_Rules || return 1
			fi
		else
			Reconcile_Firewall_Rules || return 1
		fi
		Time_Is_Ready || Mark_Time_Dependent_State_Pending || return 1
		Confirm_Firewall_Ready || return 1
		if ! Time_Is_Ready; then
			if Wait_For_Time; then
				Wait_For_Lock "$@" || return 1
				if Time_Dependent_State_Pending; then
					Activate_Time_Dependent_State || { Log error -s "Failed To Activate Time-Dependent Rules"; echo; return 1; }
					startupsettingspending="1"
				else
					Reconcile_Firewall_Rules || return 1
				fi
			else
				echo "[!] Router Time Is Not Synchronized - Logging And Temporary Rules Remain Pending"
			fi
		fi
		Ensure_Startup_Runtime "$startupsettingspending" || return 1
		nocfg="1"
		nolog="2"
		return 0
	fi

	Wait_For_Lock "$@" || { Log error -s "Firewall-Start Could Not Acquire State Lock"; return 1; }
	# Another queued firewall event may have completed the v8 upgrade while
	# this process waited. Reload its committed version before checking policy.
	Load_Config || { Log error -s "Firewall-Start Could Not Reload Skynet Configuration"; return 1; }
	if [ ! -f "$STARTUP_PENDING" ] && Check_IPSets && Validate_Rule_Registry "$skynetrules" && ! V8_Upgrade_Pending; then
		if Time_Is_Ready && Time_Dependent_State_Pending; then
			Activate_Time_Dependent_State || return 1
			startupsettingspending="1"
		else
			Reconcile_Firewall_Rules || return 1
			Time_Is_Ready || Mark_Time_Dependent_State_Pending || return 1
		fi
		Confirm_Firewall_Ready || return 1
		Ensure_Startup_Runtime "$startupsettingspending" || return 1
		nocfg="1"
		nolog="2"
		return 0
	fi
	echo "[i] Initializing Skynet"
	# A complete set topology alone does not prove restore/compilation succeeded.
	# Keep failed cold initialization eligible for retry until policy is verified.
	: > "$STARTUP_PENDING" && chmod 600 "$STARTUP_PENDING" || return 1
	rm -f "$STARTUP_READY" || return 1
	Check_Settings || { echo; return 1; }
	Restore_Startup_Policy || { echo; return 1; }
	if Time_Is_Ready && Time_Dependent_State_Pending; then
		Activate_Time_Dependent_State || { Log error -s "Failed To Activate Time-Dependent Rules"; echo; return 1; }
	fi
	Confirm_Firewall_Ready || return 1
	startupsettingspending="0"
	if Time_Dependent_State_Pending; then startupsettingspending="1"; fi
	Ensure_Startup_Runtime || return 1
	Release_Lock

	if ! Wait_For_Time; then
		echo "[!] Permanent Protection Active - Logging And Temporary Rules Await Time Synchronization"
		nocfg="1"
		nolog="2"
		return 0
	fi
	Wait_For_Lock "$@" || return 1
	if Time_Dependent_State_Pending; then
		Activate_Time_Dependent_State || { Log error -s "Failed To Activate Time-Dependent Rules"; echo; return 1; }
		startupsettingspending="1"
	fi
	startupcollect="1"
	if [ "$startupsettingspending" = "1" ] || [ -f "$MAINTENANCE_WEBUI_PENDING" ]; then
		Generate_WebUI_Settings || Defer_WebUI_Refresh
	fi
	Queue_Action success system restore startup lifecycle "Skynet" "Protection and time-dependent services active" \
		|| Log error -s "Failed To Queue Startup Action"
	if Is_Enabled "$forcebanmalwareupdate"; then
		Write_Config || { Log error -s "Failed To Save Configuration"; echo; return 1; }
		# The footer confirms startup before the first network-dependent feed update.
		# Keep the update in this hook so it still runs and reports its own outcome.
		startupfeedrefresh="1"
	fi
}

Dispatch_Restart() {
	Check_Lock "$@" || return 1
	if Time_Is_Ready; then Purge_Logs || true; fi
	echo "[i] Restarting Firewall Service"
	Release_Lock
	restartfirewall="1"
	restartverify="1"
	nolog="2"
	nocfg="1"
}

Restart_Firewall_Confirmed() {
	# Merlin can return success even when it drops a service notification. A new
	# successful firewall-start generation and verified live rules prove completion.
	restartgeneration="$(cat "$FIREWALL_READY" 2>/dev/null)"
	Request_Service_Restart restart_firewall || { Log error -s "Firewall Restart Request Failed${2:+ ($2)}"; return 1; }
	[ "${installwaiting:-0}" != "1" ] || echo "[i] Waiting For Skynet Startup..."
	restartattempt="0"
	restartfailure="no new firewall-start confirmation"
	while [ "$restartattempt" -lt 300 ]; do
		restartcurrent="$(cat "$FIREWALL_READY" 2>/dev/null)"
		if [ -n "$restartcurrent" ] && [ "$restartcurrent" != "$restartgeneration" ]; then
			if ! Load_Config fresh; then
				restartfailure="configuration reload failed after firewall-start"
			elif ! Check_IPSets; then
				restartfailure="IPSet verification failed after firewall-start: ${fail% }"
			elif ! Check_IPTables; then
				restartfailure="firewall rule verification failed after firewall-start: ${fail% }"
			else
				if [ "$1" != "quiet" ]; then
					Queue_Action success system refresh firewall lifecycle "Skynet" "Firewall rebuilt and protection verified" \
						|| Log error -s "Failed To Queue Firewall Restart Action"
				fi
				return 0
			fi
		fi
		sleep 1
		restartattempt=$((restartattempt + 1))
	done
	Log error -s "Firewall Restart Not Confirmed (${2:+$2: }$restartfailure) - Check Firewall-Start And Router Logs"
	return 1
}

Dispatch_Disable() {
	Check_Lock "$@" || return 1
	disableipsets="$(ipset -n list 2>/dev/null)" || { echo "[*] Failed To Inspect Skynet IPSets"; return 1; }
	disablecomplete="1"
	for disableset in Skynet-Master Skynet-MasterWL Skynet-Blacklist Skynet-BlockedRanges \
		Skynet-Whitelist Skynet-WhitelistDomains Skynet-SharedWhitelist Skynet-BlacklistDomains \
		Skynet-UserBans Skynet-TemporaryBans Skynet-UserWhitelist Skynet-IOT; do
		if ! printf '%s\n' "$disableipsets" | grep -qxF "$disableset"; then disablecomplete="0"; break; fi
	done
	if [ "$disablecomplete" = "1" ]; then
		# Collection may update policy. Finish it before saving and teardown.
		Refresh_History "all"
		echo "[i] Saving Changes"
		Require_Save_IPSets
	else
		# A failed teardown may already have removed some or all sets. Retrying
		# must not depend on those sets or replace the last complete saved policy.
		echo "[i] Incomplete IPSet State - Retaining Existing Saved Policy And Logs"
	fi
	echo "[i] Unloading Skynet Components"
	rm -f "$STARTUP_READY" "$STARTUP_PENDING" || { echo "[*] Failed To Clear Startup State"; return 1; }
	Unload_Cron "all" || { echo "[*] Failed To Remove Skynet Schedules"; return 1; }
	Unload_Skynet_Firewall_Rules || { echo "[*] Failed To Unload Skynet Firewall Rules"; echo; return 1; }
	Unload_IPSets || { echo "[*] Failed To Unload Skynet IPSets"; return 1; }
	Uninstall_WebUI_Page || { echo "[*] Failed To Remove Skynet WebUI"; return 1; }
	Log info "Skynet Disabled"
	nolog="2"
}

Restore_Update_File() {
	# A failed copy or chmod must not truncate the currently installed file.
	# Keep the replacement on the target filesystem so publication is atomic.
	updaterestoretmp="${2}.restore.$$"
	if ! cp -p "$1" "$updaterestoretmp" \
		|| { [ -n "$3" ] && ! chmod "$3" "$updaterestoretmp"; } \
		|| ! mv -f "$updaterestoretmp" "$2"; then
		rm -f "$updaterestoretmp"
		return 1
	fi
}

Restore_Update_Files() {
	updaterestorestatus="0"
	Restore_Update_File "$updatefirewallbackup" "$updatescripttarget" 755 || updaterestorestatus="1"
	# Recover the page independently, even if restoring the script failed.
	if [ "$updatewebuichanged" = "1" ]; then
		if [ "$updatewebuihadold" = "1" ]; then
			Restore_Update_File "$updatewebuibackup" "${skynetloc}/webui/skynet.asp" "" || updaterestorestatus="1"
		else
			rm -f "${skynetloc}/webui/skynet.asp" || updaterestorestatus="1"
		fi
	fi
	return "$updaterestorestatus"
}

Rollback_Update() {
	trap '' INT TERM
	updateactive="0"
	updaterollbackstatus="0"
	if ! Wait_For_Lock update; then
		updaterecoverypreserve="1"
		Log error "Skynet Update Recovery Lock Failed - Backup Files Retained ($updatefirewallbackup)"
		return 1
	fi
	if ! Restore_Update_Files; then
		updaterecoverypreserve="1"
		updaterollbackstatus="1"
		Log error "Skynet Update Recovery Failed - Backup Files Retained ($updatefirewallbackup)"
	fi
	Log info "Restarting Firewall Service"
	Release_Lock
	if ! Restart_Firewall_Confirmed quiet "update rollback"; then
		Log error "Firewall Restart Failed - Run ( service restart_firewall )"
		updaterollbackstatus="1"
	elif [ "$updaterollbackstatus" = "0" ]; then
		Log info "Previous Skynet Files Restored - Firewall Restart Confirmed"
	fi
	return "$updaterollbackstatus"
}

Dispatch_Update() {
	Check_Lock "$@" || return 1
	Require_Connection
	# /opt/bin/firewall is normally a symlink. Always update the installed script
	# itself so invocation through either the alias, symlink or full path is safe.
	updatescripttarget="/jffs/scripts/firewall"
	if [ ! -f "$updatescripttarget" ]; then
		Log error "Skynet Update Failed - Installed Script Not Found"
		echo
		exit 1
	fi
	if [ "$1" = "amtmupdate" ] && [ "$2" = "check" ]; then
		exit 0
	fi
	remotedir="https://raw.githubusercontent.com/Adamm00/IPSet_ASUS/master"
	if ! Download_File "firewall.sh" "$updatescripttarget" "$2" stage; then
		Log error "Failed To Check For Updates"
		echo
		exit 1
	fi
	updatetmp="$downloadtmp"
	remotever="$(Filter_Version < "$updatetmp")"
	# Both hashes were computed from the actual files by Download_File. No saved
	# checksum format or version bump is required to detect an older/hotfix build.
	localsha256="$downloadlocalsha256"
	remotesha256="$downloadremotesha256"
	if [ -z "$remotever" ]; then
		rm -f "$updatetmp"
		Log error "Invalid Update File Detected"
		echo
		exit 1
	fi
	if [ "$localsha256" = "$remotesha256" ] && [ "$2" != "-f" ]; then
		rm -f "$updatetmp"
		Log info "Skynet Up To Date - $(Filter_Version < "$0") (${localsha256})"
		nolog="2"
	elif [ "$localsha256" != "$remotesha256" ] && [ "$2" = "check" ]; then
		rm -f "$updatetmp"
		Log info "Skynet Update Detected - $remotever (${remotesha256})"
		nolog="2"
	elif [ "$2" = "-f" ]; then
		echo "[i] Forcing Update"
	fi
	if [ "$localsha256" != "$remotesha256" ] || [ "$2" = "-f" ] && [ "$nolog" != "2" ]; then
		Log info "New Version Detected - Updating To $remotever (${remotesha256})"
		mkdir -p "${skynetloc}/webui" || { rm -f "$updatetmp"; Log error "Failed To Prepare WebUI Directory"; echo; exit 1; }
		if ! Download_File "webui/skynet.asp" "${skynetloc}/webui/skynet.asp" "$2" stage; then
			rm -f "$updatetmp"
			Log error "Skynet Update Failed While Staging WebUI - Existing Files Retained"
			echo
			exit 1
		fi
		updatewebuitmp="$downloadtmp"
		updatewebuichanged="$downloadchanged"
		updatefirewallbackup="${updatescripttarget}.old.$$"
		updatewebuibackup="${skynetloc}/webui/skynet.asp.old.$$"
		updatewebuihadold="0"
		if [ -f "${skynetloc}/webui/skynet.asp" ]; then
			updatewebuihadold="1"
		fi
		if ! cp -f "$updatescripttarget" "$updatefirewallbackup" \
			|| { [ "$updatewebuichanged" = "1" ] && [ "$updatewebuihadold" = "1" ] \
				&& ! cp -f "${skynetloc}/webui/skynet.asp" "$updatewebuibackup"; }; then
			rm -f "$updatetmp" "$updatewebuitmp" "$updatefirewallbackup" "$updatewebuibackup"
			Log error "Skynet Update Failed - Unable To Back Up Existing Files"
			echo
			exit 1
		fi
		echo "[i] Saving Changes"
		Require_Save_IPSets "before update to $remotever"
		echo "[i] Unloading Skynet Components"
		updateactive="1"
		# Any recovery restart must also reinstall per-boot cron/WebUI state,
		# even if a partial unload left the existing IPSets intact.
		if ! { updatestage="startup readiness"; rm -f "$STARTUP_READY" \
			&& updatestage="scheduled jobs" && Unload_Cron "all" \
			&& updatestage="firewall rules" && Unload_Skynet_Firewall_Rules \
			&& updatestage="IPSets" && Unload_IPSets \
			&& updatestage="WebUI" && Uninstall_WebUI_Page; }; then
			Log error "Failed To Unload Skynet Components ($updatestage) - Restoring Previous Installation"
			echo
			exit 1
		fi
		if ! { updatestage="publish WebUI"; { [ "$updatewebuichanged" != "1" ] \
			|| mv -f "$updatewebuitmp" "${skynetloc}/webui/skynet.asp"; } \
			&& updatestage="publish script" && mv -f "$updatetmp" "$updatescripttarget"; }; then
			Log error "Skynet Update Failed ($updatestage) - Restoring Previous Files"
			echo
			exit 1
		fi
		Log info "Restarting Firewall Service"
		# The startup hook must acquire the state lock before it can confirm recovery.
		Release_Lock
		if Restart_Firewall_Confirmed quiet "update to $remotever"; then
			updateactive="0"
			echo
			exit 0
		fi
		Log error "Firewall Restart Failed - Restoring Previous Skynet Files"
		echo
		exit 1
	fi
}

Settings_AutoUpdate() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			autoupdateold="$autoupdate"
			autoupdate="enabled"
			if ! Unload_Cron "checkupdate" || ! Load_Cron "autoupdate" || ! Write_Config; then
				Unload_Cron "autoupdate" >/dev/null 2>&1
				autoupdate="$autoupdateold"
				if Is_Enabled "$autoupdate"; then Load_Cron "autoupdate"; else Load_Cron "checkupdate"; fi
				echo "[*] Failed To Update Auto-Update Schedule"
				echo
				exit 1
			fi
			nocfg="1"
			echo "[i] Skynet Auto-Updates Enabled"
		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			autoupdateold="$autoupdate"
			autoupdate="disabled"
			if ! Unload_Cron "autoupdate" || ! Load_Cron "checkupdate" || ! Write_Config; then
				Unload_Cron "checkupdate" >/dev/null 2>&1
				autoupdate="$autoupdateold"
				if Is_Enabled "$autoupdate"; then Load_Cron "autoupdate"; else Load_Cron "checkupdate"; fi
				echo "[*] Failed To Update Auto-Update Schedule"
				echo
				exit 1
			fi
			nocfg="1"
			echo "[i] Skynet Auto-Updates Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Settings_MalwareSchedule() {
	[ "$#" -ge 3 ] && [ "$#" -le 4 ] || Command_Not_Recognized
	case "$3" in
		daily|weekly) malwareschedulenew="$3" ;;
		disable) malwareschedulenew="disabled" ;;
		*) Command_Not_Recognized ;;
	esac
	malwarehournew="${4:-${banmalwarehour:-auto}}"
	case "$malwarehournew" in
		auto|[0-9]|1[0-9]|2[0-3]) ;;
		*) echo "[*] Malware Update Hour Must Be auto Or 0-23"; return 2 ;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	[ "$malwareschedulenew:$malwarehournew" != "$banmalwareupdate:${banmalwarehour:-auto}" ] || return 0
	malwarescheduleold="$banmalwareupdate"
	malwarehourold="${banmalwarehour:-auto}"
	malwareforceold="$forcebanmalwareupdate"
	banmalwarehour="$malwarehournew"
	malwareschedulestatus="0"
	Unload_Cron banmalware || malwareschedulestatus="1"
	if [ "$malwareschedulestatus" = "0" ]; then
		case "$malwareschedulenew" in
			daily) Load_Cron banmalwaredaily || malwareschedulestatus="1" ;;
			weekly) Load_Cron banmalwareweekly || malwareschedulestatus="1" ;;
		esac
	fi
	if [ "$malwareschedulestatus" = "0" ]; then
		banmalwareupdate="$malwareschedulenew"
		if [ "$banmalwareupdate" != "disabled" ] && [ "$banmalwareupdate" != "$malwarescheduleold" ]; then
			forcebanmalwareupdate="enabled"
		fi
		Write_Config || malwareschedulestatus="1"
	fi
	if [ "$malwareschedulestatus" != "0" ]; then
		banmalwareupdate="$malwarescheduleold"
		banmalwarehour="$malwarehourold"
		forcebanmalwareupdate="$malwareforceold"
		Unload_Cron banmalware >/dev/null 2>&1
		case "$malwarescheduleold" in daily) Load_Cron banmalwaredaily ;; weekly) Load_Cron banmalwareweekly ;; esac
		echo "[*] Failed To Update Malware Schedule"; echo; return 1
	fi
	nocfg="1"
	echo "[i] Malware Blacklist Schedule - $banmalwareupdate (Hour: $banmalwarehour)"
}

Settings_LogMode() {
	case "$3" in
		enable) logmodenew="enabled"; logmodemessage="Logging Enabled" ;;
		disable) logmodenew="disabled"; logmodemessage="Logging Disabled" ;;
		*) Command_Not_Recognized ;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	Refresh_History
	logmodeold="$logmode"
	Acquire_Firewall_Lock || return 1
	Unload_LogIPTables
	logmode="$logmodenew"
	if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Write_Config; then
		Unload_LogIPTables
		logmode="$logmodeold"
		Load_LogIPTables || Log error -s "Failed To Restore Logging Rules"
		Release_Firewall_Lock
		echo "[*] Failed To Update Logging"; echo
		return 1
	fi
	Release_Firewall_Lock
	# Persist enforcement before presentation work. A later failure is reported
	# without discarding the mode already installed in the firewall.
	nocfg="1"
	Load_Cron collect || { Defer_WebUI_Refresh; Log error -s "Failed To Update Packet Collection Schedule"; return 1; }
	if Is_Enabled "$logmode" && Is_Enabled "$displaywebui"; then
		Load_Cron genstats || { Defer_WebUI_Refresh; Log error -s "Failed To Update Statistics Schedule"; return 1; }
	else
		Unload_Cron genstats || { Defer_WebUI_Refresh; Log error -s "Failed To Update Statistics Schedule"; return 1; }
	fi
	Generate_WebUI_Settings || Defer_WebUI_Refresh
	echo "[i] $logmodemessage"
}

Settings_Packet_Category() {
	case "$3" in enable) categorynew="enabled" ;; disable) categorynew="disabled" ;; *) Command_Not_Recognized ;; esac
	case "$2" in
		loginvalid) categoryold="$loginvalid"; categorylabel="Invalid Packet Logging" ;;
		logfirewall) categoryold="$logfirewall"; categorylabel="Firewall Drop Logging" ;;
		*) return 2 ;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	Refresh_History
	Acquire_Firewall_Lock || return 1
	Unload_LogIPTables
	case "$2" in loginvalid) loginvalid="$categorynew" ;; logfirewall) logfirewall="$categorynew" ;; esac
	if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Write_Config; then
		Unload_LogIPTables
		case "$2" in loginvalid) loginvalid="$categoryold" ;; logfirewall) logfirewall="$categoryold" ;; esac
		Load_LogIPTables || Log error -s "Failed To Restore Logging Rules"
		Release_Firewall_Lock
		echo "[*] Failed To Change $categorylabel"
		return 1
	fi
	Release_Firewall_Lock
	nocfg="1"
	echo "[i] $categorylabel $categorynew"
}

Settings_LogSize() {
	settingslogsize="$(Normalize_Log_Size "$3")" || { echo "[*] Log Size Must Be Between 10 And 200MB"; return 2; }
	Check_Lock "$@" || return 1
	Require_Running
	logsize="$settingslogsize"
	Refresh_History
	echo "[i] Log Size Set To ${logsize}MB"
}

Settings_TrafficFilter() {
	case "$3" in
		all) trafficfiltermessage="Inbound & Outbound Filtering Enabled" ;;
		inbound) trafficfiltermessage="Inbound Filtering Enabled" ;;
		outbound) trafficfiltermessage="Outbound Filtering Enabled" ;;
		*) Command_Not_Recognized ;;
	esac
	Check_Lock "$@" || return 1
	Require_Running
	Refresh_History
	trafficfilterold="$filtertraffic"
	Acquire_Firewall_Lock || exit 1
	Unload_LogIPTables
	if ! Unload_IOT_Rules; then
		Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
		Load_LogIPTables || Log error -s "Failed To Restore Logging Rules"
		echo "[*] Failed To Unload IoT Firewall Rules"; echo; exit 1
	fi
	Unload_IPTables
	filtertraffic="$3"
	if Load_IPTables && Load_IOT_Rules && Load_LogIPTables && Check_Applied_Firewall_Rules && Write_Config; then
		Release_Firewall_Lock
		nocfg="1"
		echo "[i] $trafficfiltermessage"
		return 0
	fi
	Unload_LogIPTables
	Unload_IOT_Rules 2>/dev/null
	Unload_IPTables
	filtertraffic="$trafficfilterold"
	# Recovery of one component must not prevent recovery of the others.
	Load_IPTables || Log error -s "Failed To Restore Previous Traffic Filtering Rules"
	Load_IOT_Rules || Log error -s "Failed To Restore IoT Firewall Rules"
	Load_LogIPTables || Log error -s "Failed To Restore Logging Rules"
	echo "[*] Failed To Update Traffic Filtering"
	echo
	exit 1
}

Settings_UnbanPrivate() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			unbanprivateip="enabled"
			echo "[i] Unban Private IP Enabled"

		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			unbanprivateip="disabled"
			echo "[i] Unban Private IP Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Restore_Source_Policy_Setting() {
	# Restore saved bytes independently of live rollback; never save a failed
	# live recovery over the last good offline policy.
	trap '' INT TERM
	policysettingactive="0"
	policysettingrollback="0"
	case "$policysettingname" in
		banaiprotect) banaiprotect="$policysettingold" ;;
		cdnwhitelist) cdnwhitelist="$policysettingold" ;;
	esac
	Restore_IPSet_Snapshot "$policysettingset" "$policysettingdir/live" || policysettingrollback="1"
	if ! cmp -s "$policysettingdir/saved" "$skynetipset"; then
		policysettingrestore="${skynetipset}.setting-restore.$$"
		if ! cp -p "$policysettingdir/saved" "$policysettingrestore" \
			|| ! mv -f "$policysettingrestore" "$skynetipset"; then policysettingrollback="1"; fi
		rm -f "$policysettingrestore"
	fi
	if [ "$policysettingpending" = "1" ]; then
		Mark_Durable_State_Pending || policysettingrollback="1"
	fi
	if [ "$policysettingrollback" != "0" ]; then
		policysettingpreserve="1"
		Log error -s "Failed To Restore $policysettinglabel - Recovery Snapshots Retained ($policysettingdir)"
		return 1
	fi
	rm -rf "$policysettingdir"
}

Settings_Source_Policy() {
	case "$3" in enable) policysettingnew="enabled" ;; disable) policysettingnew="disabled" ;; *) Command_Not_Recognized ;; esac
	Check_Lock "$@" || return 1
	Require_Running
	case "$2:$3" in banaiprotect:enable) Require_Connection ;; esac
	Refresh_History
	policysettingname="$2"
	case "$policysettingname" in
		banaiprotect) policysettingold="$banaiprotect"; policysettingset="Skynet-Blacklist"; policysettinglabel="AiProtection Setting" ;;
		cdnwhitelist) policysettingold="$cdnwhitelist"; policysettingset="Skynet-Whitelist"; policysettinglabel="CDN Whitelist Setting" ;;
		*) return 2 ;;
	esac
	policysettingdir="$TMP_DIR/source-policy.$$"
	mkdir -m 700 "$policysettingdir" || return 1
	if ! ipset save "$policysettingset" > "$policysettingdir/live" \
		|| ! cp -p "$skynetipset" "$policysettingdir/saved"; then
		rm -rf "$policysettingdir"
		return 1
	fi
	policysettingpending="0"
	[ ! -f "$DURABLE_PENDING" ] || policysettingpending="1"
	policysettingactive="1"
	policysettingstatus="0"
	case "$policysettingname" in
		banaiprotect)
			banaiprotect="$policysettingnew"
			if [ "$policysettingnew" = enabled ]; then Refresh_AiProtect || policysettingstatus="1"
			else Remove_IPSet_Entries Skynet-Blacklist BanAiProtect || policysettingstatus="1"; fi
		;;
		cdnwhitelist)
			cdnwhitelist="$policysettingnew"
			Whitelist_CDN || policysettingstatus="1"
		;;
	esac
	if [ "$policysettingstatus" = "0" ]; then
		# Do not let a signal roll back policy after the config commit succeeds.
		trap '' INT TERM
		if ! Update_Block_Counts strict || ! Save_IPSets || ! Write_Config; then policysettingstatus="1"; fi
	fi
	if [ "$policysettingstatus" != "0" ]; then
		Restore_Source_Policy_Setting || Log error -s "Source Setting Recovery Requires Inspection"
		Set_Cleanup_Traps
		echo "[*] Failed To Change $policysettinglabel"
		return 1
	fi
	policysettingactive="0"
	nocfg="1"
	Set_Cleanup_Traps
	rm -rf "$policysettingdir"
	echo "[i] $policysettinglabel $policysettingnew"
}

Settings_AiProtect() {
	Settings_Source_Policy "$@"
}

Settings_SecureMode() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			securemode="enabled"
			Enforce_Secure_Mode || return 1
			echo "[i] Secure Mode Enabled"
		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			securemode="disabled"
			echo "[i] Secure Mode Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Settings_ExtendedStats() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			extendedstats="enabled"
			echo "[i] Extended Statistics Enabled"
		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			extendedstats="disabled"
			echo "[i] Extended Statistics Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Settings_Syslog() {
	Check_Lock "$@" || return 1
	Require_Running
	if [ "$#" -lt 3 ] || [ "$#" -gt 4 ] || { [ "$2" = "syslog1" ] && [ "$#" -ne 3 ]; }; then
		echo "[*] Use settings syslog auto Or settings syslog <file> [rotated-file]"; echo; exit 2
	fi
	case "$3" in
		auto|default)
			[ "$#" -eq 3 ] || { echo "[*] Automatic Syslog Does Not Accept File Paths"; echo; exit 2; }
			syslogmode="auto"
			Resolve_Syslog_Sources
		;;
		*)
			syslognew="$syslogloc"; syslognewarchive="$syslog1loc"
			if [ "$2" = "syslog1" ]; then syslognewarchive="$3"
			else syslognew="$3"; [ "$#" -ne 4 ] || syslognewarchive="$4"; fi
			if ! Validate_Syslog_Path "$syslognew" || ! Validate_Syslog_Path "$syslognewarchive" || [ "$syslognew" = "$syslognewarchive" ]; then
				echo "[*] Invalid Syslog Paths - Use Different Absolute Files In Existing Directories"; echo; exit 2
			fi
			syslogmode="custom"
			syslogloc="$syslognew"; syslog1loc="$syslognewarchive"
			unset "syslognew" "syslognewarchive"
		;;
	esac
	echo "[i] Syslog Source ($syslogmode): $syslogloc"
	echo "[i] Rotated Syslog: $syslog1loc"
}

Settings_IOT() {
	Check_Lock "$@" || return 1
	Require_Running
	if [ -z "$3" ]; then echo "[*] Option Not Specified - Exiting"; echo; exit 2; fi
	case "$3" in
		enable)
			Set_IOT_Blocking "enabled" || { echo; exit 1; }
			echo "[i] IoT WAN Blocking Enabled"
		;;
		disable)
			Set_IOT_Blocking "disabled" || { echo; exit 1; }
			echo "[i] IoT WAN Blocking Disabled - Device List Preserved"
		;;
		unban)
			iotlist="$(Normalize_Arguments_From 4 "$@")" || { echo "[*] Device List Can't Be Empty"; echo; exit 2; }
			for iotentry in $iotlist; do
				if ! printf '%s\n' "$iotentry" | Is_IPRange; then echo "[*] $iotentry Is Not A Valid IP/Range"; echo; exit 2; fi
			done
			Mark_Durable_State_Pending || { echo "[*] Failed To Prepare IoT Device List Save"; echo; exit 1; }
			Update_IPSet_Batch del Skynet-IOT "" "$iotlist" || { echo; exit 1; }
			echo "[i] IoT Device List Updated"
		;;
		ban)
			iotlist="$(Normalize_Arguments_From 4 "$@")" || { echo "[*] Device List Can't Be Empty"; echo; exit 2; }
			for iotentry in $iotlist; do
				if ! printf '%s\n' "$iotentry" | Is_IPRange; then echo "[*] $iotentry Is Not A Valid IP/Range"; echo; exit 2; fi
			done
			desc="$(date +"%b %e %T")"
			Mark_Durable_State_Pending || { echo "[*] Failed To Prepare IoT Device List Save"; echo; exit 1; }
			Update_IPSet_Batch add Skynet-IOT "IOTBan: $desc" "$iotlist" || { echo; exit 1; }
			echo "[i] IoT Device List Updated"
		;;
		view)
			Display_Header "6"
			iotviewneighbors="$TMP_DIR/iot-view-neighbors.$$"
			ip neigh 2>/dev/null \
				| grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3} ' \
				| sort -n -t . -k 1,1 -k 2,2 -k 3,3 -k 4,4 \
				> "$iotviewneighbors"
			Prepare_Client_Name_Data "$iotviewneighbors" || :
			while IFS=' ' read -r ipaddr _neighcommand _neighdevice _neighlabel macaddr _neighstate _neighrest; do
				Resolve_Client_Name
				if ipset test Skynet-IOT "$ipaddr" >/dev/null 2>&1; then
					if Is_Enabled "$iotblocked"; then
						state="$(Ylow "$(printf '%-20s' Blocked)")"
					else
						state="$(Ylow "$(printf '%-20s' Paused)")"
					fi
				elif ! printf '%s\n' "$macaddr" | Is_MAC; then
					macaddr="Unknown"
					state="$(Red "$(printf '%-20s' Offline)")"
				else
					state="$(Grn "$(printf '%-20s' Unblocked)")"
				fi
				printf '║ %-40s ║ %-16s ║ %-20s ║ %s ║\n' "$localname" "$ipaddr" "$macaddr" "$state"
			done < "$iotviewneighbors"
			Clear_Client_Name_Data
			rm -f "$iotviewneighbors"
			unset "iotviewneighbors" "_neighcommand" "_neighdevice" "_neighlabel" "_neighstate" "_neighrest" "ipaddr" "macaddr" "state" "localname"
			printf '╚══════════════════════════════════════════╩══════════════════╩══════════════════════╩══════════════════════╝\n'
			echo;echo
			case "$iotports" in
				"")
					echo "Allowed Ports: $(Grn "UDP/123 (NTP Time Sync - Default)")"
				;;
				none)
					echo "Allowed Ports: $(Grn "None")"
				;;
				*)
					echo "Allowed Traffic Protocols: $(Grn "$iotproto")"
					echo "Allowed Ports: $(Grn "$iotports")"
				;;
			esac
		;;
		ports)
			case "$4:$#" in
				default:4|reset:4) iotnewports=""; iotnewproto="udp" ;;
				none:4) iotnewports="none"; iotnewproto="$iotproto" ;;
				*)
					iotnewproto="$iotproto"
					iotnewports="$(Normalize_Arguments_From 4 "$@")" || { echo "[*] Port List Can't Be Empty"; echo; exit 2; }
				iotportcount="0"
				for port in $iotnewports; do
					if ! printf '%s\n' "$port" | Is_Port; then echo "[*] $port Is Not A Valid Port"; echo; exit 2; fi
					iotportcount=$((iotportcount + 1))
				done
				if [ "$iotportcount" -gt "15" ]; then echo "[*] A Maximum Of 15 Ports Can Be Configured"; echo; exit 2; fi
				;;
			esac
			Set_IOT_Rule_Options "$iotnewports" "$iotnewproto" || { echo; exit 1; }
			case "$iotnewports" in
				"") echo "[i] IoT Allowed Ports Set To UDP/123 For NTP Time Sync" ;;
				none) echo "[i] All IoT WAN Ports Blocked" ;;
				*) echo "[i] IoT Allowed Ports Updated" ;;
			esac
		;;
		proto)
			case "$4:$#" in
				udp:4|tcp:4|all:4) iotnewproto="$4" ;;
				*) echo "[*] Protocol Must Be udp, tcp Or all"; echo; exit 2 ;;
			esac
			case "$iotports" in
				"")
					# Selecting a protocol converts the default NTP rule into an explicit
					# custom port 123 policy.
					iotnewports="123"
				;;
				none)
					echo "[*] Configure Custom Ports Before Selecting A Protocol"
					echo
					exit 2
				;;
				*) iotnewports="$iotports" ;;
			esac
			Set_IOT_Rule_Options "$iotnewports" "$iotnewproto" || { echo; exit 1; }
			echo "[i] IoT Allowed Protocol Set To $iotnewproto"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
	if [ "$3" != "view" ]; then
		echo "[i] Saving Changes"
		Save_IPSets || { echo "[*] Failed To Save IoT Device List"; echo; exit 1; }
	fi
}

Settings_IOTLogging() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			iotloggingold="$iotlogging"
			Acquire_Firewall_Lock || exit 1
			Unload_LogIPTables
			iotlogging="enabled"
			if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Write_Config; then
				Unload_LogIPTables
				iotlogging="$iotloggingold"
				Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
				echo "[*] Failed To Enable IoT Block Logging"; echo; exit 1
			fi
			Release_Firewall_Lock
			nocfg="1"
			echo "[i] IoT Block Logging Enabled"
		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			Purge_Logs
			iotloggingold="$iotlogging"
			Acquire_Firewall_Lock || exit 1
			Unload_LogIPTables
			iotlogging="disabled"
			if ! Load_LogIPTables || ! Check_Applied_Firewall_Rules || ! Write_Config; then
				Unload_LogIPTables
				iotlogging="$iotloggingold"
				Load_LogIPTables || Log error -s "Failed To Restore IoT Logging Rules"
				echo "[*] Failed To Disable IoT Block Logging"; echo; exit 1
			fi
			Release_Firewall_Lock
			nocfg="1"
			echo "[i] IoT Block Logging Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Settings_CountryLookup() {
	case "$3" in
		enable)
			Check_Lock "$@" || return 1
			Require_Running
			lookupcountry="enabled"
			echo "[i] Country Lookups For Stat Data Enabled"
		;;
		disable)
			Check_Lock "$@" || return 1
			Require_Running
			lookupcountry="disabled"
			echo "[i] Country Lookups For Stat Data Disabled"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Settings_CDNWhitelist() {
	Settings_Source_Policy "$@"
}

Settings_WebUI() {
	case "$3" in enable|disable) ;; *) Command_Not_Recognized ;; esac
	Check_Lock "$@" || return 1
	Require_Running
	Refresh_History
	webuiold="$displaywebui"
	case "$3" in
		enable)
			if ! Addon_API_Supported; then
				echo "[*] Firmware Version Not Supported - Please Update To Use This Feature"
				return 2
			fi
			displaywebui="enabled"
			if ! Install_WebUI_Page; then
				displaywebui="$webuiold"
				if Is_Enabled "$displaywebui"; then Install_WebUI_Page; else Uninstall_WebUI_Page; fi
				echo "[*] Failed To Enable WebUI"; return 1
			fi
		;;
		disable)
			Uninstall_WebUI_Page || { echo "[*] Failed To Disable WebUI"; return 1; }
			displaywebui="disabled"
		;;
	esac
	# Commit integration before generating optional charts. A chart failure must
	# not leave a mounted page paired with a saved disabled setting.
	if ! Write_Config; then
		displaywebui="$webuiold"
		if Is_Enabled "$displaywebui"; then Install_WebUI_Page; else Uninstall_WebUI_Page; fi
		echo "[*] Failed To Save WebUI Setting"; return 1
	fi
	nocfg="1"
	if Is_Enabled "$displaywebui"; then
		Generate_WebUI_Settings || Defer_WebUI_Refresh
		echo "[i] WebUI Enabled"
		echo "[i] Generating Stats"
		Generate_Stats || Log info -s "Statistics Generation Deferred - WebUI Enabled"
		return 0
	else
		echo "[i] WebUI Disabled"
	fi
}

Settings_Unknown() {
	Command_Not_Recognized
}

Dispatch_Settings() {
	case "$2" in
		autoupdate) Settings_AutoUpdate "$@" ;;
		banmalware) Settings_MalwareSchedule "$@" ;;
		logmode) Settings_LogMode "$@" ;;
		loginvalid|logfirewall) Settings_Packet_Category "$@" ;;
		logsize) Settings_LogSize "$@" ;;
		filter) Settings_TrafficFilter "$@" ;;
		unbanprivate) Settings_UnbanPrivate "$@" ;;
		banaiprotect) Settings_AiProtect "$@" ;;
		securemode) Settings_SecureMode "$@" ;;
		extendedstats) Settings_ExtendedStats "$@" ;;
		syslog|syslog1) Settings_Syslog "$@" ;;
		iot) Settings_IOT "$@" ;;
		iotlogging) Settings_IOTLogging "$@" ;;
		lookupcountry) Settings_CountryLookup "$@" ;;
		cdnwhitelist) Settings_CDNWhitelist "$@" ;;
		webui) Settings_WebUI "$@" ;;
		*) Settings_Unknown "$@" ;;
	esac
	settingscommandstatus="$?"
	[ "$settingscommandstatus" = "0" ] || return "$settingscommandstatus"
	settingsactionarea="settings"
	settingsactiontarget="$2"
	settingsactiontype="value"
	settingsactionoperation="update"
	settingsactionentries="$3"
	settingsactiondetail=""
	case "$2:$3" in
		iot:view) return 0 ;;
		iot:enable|iotlogging:enable) settingsactionarea="iot"; settingsactionoperation="enable" ;;
		iot:disable|iotlogging:disable) settingsactionarea="iot"; settingsactionoperation="disable" ;;
		iot:ban) settingsactionarea="iot"; settingsactionoperation="add"; shift 3; settingsactionentries="$*" ;;
		iot:unban) settingsactionarea="iot"; settingsactionoperation="remove"; shift 3; settingsactionentries="$*" ;;
		iot:ports|iot:proto) settingsactionarea="iot"; shift 3; settingsactionentries="$*" ;;
		*:enable) settingsactionoperation="enable" ;;
		*:disable) settingsactionoperation="disable" ;;
		banmalware:*) settingsactiontype="schedule"; settingsactiondetail="Hour: $banmalwarehour (router local time, minute 25)" ;;
		logsize:*) settingsactiontype="megabytes" ;;
		filter:*) settingsactiontype="direction" ;;
		syslog:*|syslog1:*)
			settingsactiontype="path"
			settingsactionentries="$syslogloc"
			if [ "$syslogmode" = "auto" ]; then settingsactiondetail="Automatic"; else settingsactiondetail="Custom"; fi
			settingsactiondetail="$settingsactiondetail; Rotated syslog: $syslog1loc"
		;;
	esac
	[ -n "$settingsactionentries" ] || settingsactionentries="$settingsactiontarget"
	Queue_Action success "$settingsactionarea" "$settingsactionoperation" "$settingsactiontarget" "$settingsactiontype" "$settingsactionentries" "$settingsactiondetail" \
		|| {
			# Enforcement already succeeded; retain its configuration even when
			# the action journal cannot accept the corresponding record.
			[ "$nocfg" = "1" ] || Write_Config || Log error -s "Failed To Save Committed Setting"
			nocfg="1"
			Log error -s "Failed To Queue Committed Setting Action"
			return 1
		}
}

Apply_WebUI_Backup() {
	# Reuse the CLI archive and its state lock. Never add a raw .tar.gz web link.
	settingsresult="error"
	if Run_WebUI_Command debug backup; then
		if ln -sf "${skynetloc}/Skynet-Backup.tar.gz" /www/user/skynet/backup.cab; then
			settingsresult="success"
		else
			Log error "Backup Created But WebUI Download Could Not Be Mounted"
		fi
	fi
	Publish_WebUI_Result
}

Apply_WebUI_Restart() {
	settingsresult="error"
	webuirestartoutput="$TMP_DIR/webui-restart-output.$$"
	if Run_WebUI_Command restart > "$webuirestartoutput" 2>&1; then
		settingsresult="success"
	elif grep -qE 'Lock File Detected|Lock file busy' "$webuirestartoutput"; then
		settingsresult="busy"
	else
		Log error "WebUI Firewall Restart Failed"
	fi
	rm -f "$webuirestartoutput"
	Publish_WebUI_Result
}

Apply_WebUI_Restore() {
	settingsresult="validation"
	webuirestorecreated="$(am_settings_get skynet_backup_created)"
	webuirestoreid="$(am_settings_get skynet_backup_id)"
	Resolve_Backup_Point "$webuirestoreid" || { Publish_WebUI_Result; return 2; }
	case "$webuirestorecreated" in ""|0|*[!0-9]*) Publish_WebUI_Result; return 2 ;; esac
	[ "${#webuirestorecreated}" -le 12 ] || { Publish_WebUI_Result; return 2; }
	webuirestoreoutput="$TMP_DIR/webui-restore-output"
	# Export explicitly for BusyBox and isolate the values from this parent process.
	# Debug_Restore reads them in the worker's environment, not in this subshell's parent.
	# shellcheck disable=SC2030
	if (export SKYNET_BACKUP_CREATED="$webuirestorecreated" SKYNET_BACKUP_ID="$webuirestoreid"; Run_WebUI_Command debug restore) > "$webuirestoreoutput" 2>&1; then
		settingsresult="success"
	else
		webuirestorestatus="$?"
		settingsresult="error"
		if grep -qE 'Lock File Detected|Lock file busy' "$webuirestoreoutput"; then settingsresult="busy"
		elif [ "$webuirestorestatus" = "2" ]; then settingsresult="validation"
		fi
		grep '^\[\*\]' "$webuirestoreoutput" | while IFS= read -r webuirestoreline; do Log error "${webuirestoreline#"[*] "}"; done
		Log error "WebUI Backup Restore Failed (exit $webuirestorestatus)"
	fi
	rm -f "$webuirestoreoutput"
	# The worker may have replaced configuration or rolled it back. Publish the
	# installed values, not the parent process's pre-restore settings.
	Load_Config fresh || return 1
	Publish_WebUI_Result
}

Dispatch_WebUI() {
	SKYNET_ACTION_ORIGIN="webui"
	# Only this dispatcher publishes completion for the submitted request.
	# Worker and scheduled payloads cannot acknowledge an unrelated browser action.
	nocfg="1"
	nolog="2"
	webuiaction="${2%_*}"
	webuirequestid="${2##*_}"
	case "$webuirequestid" in ""|*[!0-9]*) webuirequestid=""; return 2 ;; esac
	[ "${#webuirequestid}" -le 32 ] || { webuirequestid=""; return 2; }
	[ -f /usr/sbin/helper.sh ] || return 1
	# shellcheck disable=SC1091
	. /usr/sbin/helper.sh
	# Snapshot Merlin's input once. A queued older service event must not apply
	# fields submitted by another tab; the event and payload carry the same ID.
	if ! cp -f "$_am_settings_path" "$TMP_DIR/webui-settings" \
		|| ! cmp -s "$_am_settings_path" "$TMP_DIR/webui-settings"; then
		settingsresult="busy"
		Publish_WebUI_Result
		return 1
	fi
	_am_settings_path="$TMP_DIR/webui-settings"
	if [ "$(am_settings_get skynet_request)" != "$webuirequestid" ]; then
		settingsresult="busy"
		Publish_WebUI_Result
		return 1
	fi
	if [ "$3" != "deferred" ]; then
		# A fresh process owns its workspace and completion payload. Detach all
		# WebUI work, including rule changes that restart DNS, so the synchronous
		# service-event hook returns before any worker requests another service.
		sh "$0" webui "$2" deferred </dev/null >/dev/null 2>&1 &
		return 0
	fi
	case "$webuiaction" in
		SkynetStats|SkynetStatsReset|SkynetSettings|apply|SkynetBackup|SkynetRestart|SkynetRestore|SkynetBanMalware|banmalware|SkynetCountries|countries|SkynetRules|rules|SkynetIOT|iot)
			webuisummary="1"
		;;
	esac
	if ! Wait_For_Service_Idle; then
		settingsresult="busy"
		Publish_WebUI_Result
		return 1
	fi
	# WebUI actions publish their own result payloads and remain silent in the
	# background service-event process.
	nolog="2"
	case "$webuiaction" in
		SkynetStats)
			Apply_WebUI_Stats
		;;
		SkynetStatsReset)
			Apply_WebUI_Stats reset
		;;
		SkynetSettings|apply)
			Apply_WebUI_Settings
		;;
		SkynetSettingsLoad|load)
			nocfg="1"
			settingsresult="success"
			Generate_WebUI_Settings
		;;
		SkynetBackup)
			Apply_WebUI_Backup
		;;
		SkynetRestart)
			Apply_WebUI_Restart
		;;
		SkynetRestore)
			Apply_WebUI_Restore
		;;
		SkynetHistory)
			Apply_WebUI_History
		;;
		SkynetSources)
			Apply_WebUI_Source_Search
		;;
		SkynetBanMalware|banmalware)
			Apply_WebUI_Threat_Feeds
		;;
		SkynetCountries|countries)
			Apply_WebUI_Countries
		;;
		SkynetRules|rules)
			Apply_WebUI_Rules || commandfailed="$?"
		;;
		SkynetIOT|iot)
			Check_Lock "$@" || return 1
			Apply_WebUI_IOT || commandfailed="$?"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Select_Debug_Watch_Line() {
	debugwatchline="$1"
	debugwatchrecord="${debugwatchline#*kernel: }"
	[ "$debugwatchrecord" != "$debugwatchline" ] || return 1
	# Some loggers retain the kernel uptime before the firewall prefix.
	case "$debugwatchrecord" in \[*\]\ \[BLOCKED\ -\ *) debugwatchrecord="${debugwatchrecord#*] }" ;; esac
	case "$debugwatchrecord" in
		'[BLOCKED - INVALID] '*) debugwatchfield="DST"; debugwatchcolour="Blue" ;;
		'[BLOCKED - FIREWALL] '*) debugwatchfield="SRC"; debugwatchcolour="Blue" ;;
		'[BLOCKED - INBOUND] '*) debugwatchfield="SRC"; debugwatchcolour="Ylow" ;;
		'[BLOCKED - OUTBOUND] '*|'[BLOCKED - IOT] '*) debugwatchfield="DST"; debugwatchcolour="Red" ;;
		*) return 1 ;;
	esac
	case "$debugwatchmode" in
		ip) case " $debugwatchrecord " in *" SRC=$debugwatchvalue "*|*" DST=$debugwatchvalue "*) ;; *) return 1 ;; esac ;;
		port) case " $debugwatchrecord " in *" SPT=$debugwatchvalue "*|*" DPT=$debugwatchvalue "*) ;; *) return 1 ;; esac ;;
	esac
}

Print_Debug_Watch_Line() {
	case "$debugwatchcolour" in
		Blue) Blue "$debugwatchline" ;;
		Ylow) Ylow "$debugwatchline" ;;
		*) Red "$debugwatchline" ;;
	esac
	Is_Enabled "$extendedstats" || return 0
	case "$debugwatchfield" in
		SRC) debugwatchtoken=${debugwatchline#* SRC=} ;;
		DST) debugwatchtoken=${debugwatchline#* DST=} ;;
		*) return 0 ;;
	esac
	[ "$debugwatchtoken" = "$debugwatchline" ] && return 0
	debugwatchtoken=${debugwatchtoken%% *}
	debugwatchip=${debugwatchtoken%%,*}
	[ -n "$debugwatchip" ] || return 0
	# Limit the live enrichment scan to the newest 100 dnsmasq records.
	debugwatchdomains="$(tail -n 100 /opt/var/log/dnsmasq.log 2>/dev/null \
		| awk -v ip="$debugwatchip" '/reply / && $NF == ip { print $(NF-2) }' \
		| Strip_Domain | Filter_OutIP | xargs)"
	[ -z "$debugwatchdomains" ] || Red "Associated Domain(s) - [$debugwatchdomains]"
}

Debug_Watch() {
	Require_Running
	if [ "$logmode" = "disabled" ]; then echo "[*] Logging Is Disabled - Exiting!"; echo; exit 2; fi
	debugwatchmode="$3"
	debugwatchvalue="$4"
	case "$debugwatchmode" in
		ip)
			printf '%s\n' "$debugwatchvalue" | Is_IP || { echo "[*] $debugwatchvalue Is Not A Valid IP"; echo; exit 2; }
			debugwatchvalue="$(Normalize_IPSet_Entry ip "$debugwatchvalue")" || return 2
			echo "[i] Filtering Entries Involving IP $debugwatchvalue"
		;;
		port)
			printf '%s\n' "$debugwatchvalue" | Is_Port || { echo "[*] $debugwatchvalue Is Not A Valid Port"; echo; exit 2; }
			debugwatchvalue="$(printf '%s\n' "$debugwatchvalue" | awk '{print $0+0}')" || return 2
			echo "[i] Filtering Entries Involving Port $debugwatchvalue"
		;;
		*) debugwatchmode="all" ;;
	esac
	trap 'echo;echo;echo "[*] Interrupted"; break; Purge_Logs' INT
	echo "[i] Watching Syslog For Log Entries (ctrl +c) To Stop"
	echo
	Purge_Logs
	tail -F "$syslogloc" | while IFS= read -r debugwatchline; do
		Select_Debug_Watch_Line "$debugwatchline" || continue
		Print_Debug_Watch_Line
	done
	Set_Cleanup_Traps
	nocfg="1"
}

Debug_Info() {
	debugpublicip="$(nvram get wan0_ipaddr)"
	if Read_Active_Lock; then
		echo
		Red "[*] Lock File Detected ($lockstatuscommand) (pid=$lockstatuspid, runtime=${lockstatusruntime}s)"
		Ylow '[*] Locked Processes Generally Take 1-2 Minutes To Complete And May Result In Temporarily "Failed" Tests'
	fi
	unset "lockstatuscommand" "lockstatuspid" "lockstatusepoch" "lockstatusruntime"
	printf '╔═════════════════════ System ══════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Router Model"   "$(nvram get productid)"
	Print_Info_Row "Skynet Version" "$(Filter_Version < "$0") ($(Filter_Date < "$0"))"
	printf '║ └── %-16s │ %-82s ║\n' "SHA-256" "$(SHA256_Hash "$0")"
	Print_Info_Row "FW Version"     "$(uname -o) v$(nvram get buildno)_$(nvram get extendno) (Kernel $(uname -r)) ($(uname -v | awk "{printf \"%s %s %s\n\", \$5,\$6,\$9}"))"
	Print_Info_Row "iptables"       "$(iptables --version)"
	Print_Info_Row "ipset"          "$(ipset -v 2>/dev/null | head -n1)"
	Print_Info_Row "WAN IP"         "$debugpublicip"
	Print_Info_Row "WAN Info"       "${iface} - $(nvram get wan0_proto)"
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	printf '╔═════════════════════ Storage ═════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Install Dir"    "${skynetloc}"
	UA="$(df -h "$skynetloc" | awk 'NR==2{print $3 " / " $2}')"
	printf '║ └── %-16s │ %-82s ║\n' "Used/Total" "$UA"
	if [ -n "$swaplocation" ]; then
		Print_Info_Row "SWAP File" "$swaplocation"
		SZ="$(du -h "$swaplocation" | awk '{print $1}')"
		printf '║ └── %-16s │ %-82s ║\n' "Size" "$SZ"
	fi
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	printf '╔═════════════════════ Runtime ═════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Uptime"        "$(uptime | awk -F'( |,|:)+' '{ if ($7=="min") m=$6; else if ($7~/^day/) {d=$6;h=$8;m=$9} else {h=$6;m=$7} } {print d+0,"days,",h+0,"hours,",m+0,"minutes."}')"
	debugmemory="$(awk '
		/MemTotal:/ { total=$2 }
		/MemAvailable:/ { available=$2; found=1 }
		/MemFree:/ { free=$2 }
		END { if (!found) available=free; printf "%d %d", available / 1024, total / 1024 }
	' /proc/meminfo)"
	memavailable="${debugmemory%% *}"
	totalmem="${debugmemory#* }"
	Print_Info_Row "RAM Available/Total" "(${memavailable}M / ${totalmem}M)"
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	printf '╔═════════════════════ Lifecycle ═══════════════════════════════════════════════════════════════════════════╗\n'
	if ! Is_Enabled "$logmode"; then
		debugloggingstatus="Disabled"
	elif iptables-save 2>/dev/null | grep -qF '[BLOCKED -'; then
		debugloggingstatus="Active"
	else
		debugloggingstatus="Pending"
	fi
	Print_Info_Row "Packet Logging" "$debugloggingstatus"
	debugtemporarycount="$(ipset list Skynet-TemporaryBans 2>/dev/null | awk -F ': ' '/^Number of entries:/ {print $2; exit}')"
	case "$debugtemporarycount" in ""|*[!0-9]*) debugtemporarycount="0" ;; esac
	if Time_Dependent_State_Pending; then debugtemporarystatus="$debugtemporarycount active; restoration pending"
	else debugtemporarystatus="$debugtemporarycount active"; fi
	Print_Info_Row "Temporary Rules" "$debugtemporarystatus"
	debugnextexpiry="$(awk -F '\t' -v now="$(date +%s)" '$1 == "R2" && $9 > now && (!expiry || $9 < expiry) {expiry=$9} END {print expiry + 0}' "$skynetrules" 2>/dev/null)"
	if [ "$debugnextexpiry" -gt "0" ] 2>/dev/null; then debugnextexpirydisplay="$(Format_Threat_Feed_Time "$debugnextexpiry")"
	else debugnextexpirydisplay="None"; fi
	Print_Info_Row "Next Expiry" "$debugnextexpirydisplay"
	if Validate_Rule_Registry "$skynetrules"; then debugregistrystatus="Valid"
	else debugregistrystatus="Invalid"; fi
	V8_Upgrade_Pending && debugregistrystatus="$debugregistrystatus; v8 upgrade pending"
	Print_Info_Row "Rule Definitions" "$debugregistrystatus"
	debugmaintenancestatus="Not run since startup"
	if IFS="$(printf '\t')" read -r debugmaintenanceversion debugmaintenanceepoch debugmaintenanceresult debugmaintenancedetail 2>/dev/null < "$MAINTENANCE_STATUS" \
		&& [ "$debugmaintenanceversion" = "M1" ]; then
		if [ "$debugmaintenanceepoch" -gt "0" ] 2>/dev/null; then debugmaintenancetime="$(Format_Threat_Feed_Time "$debugmaintenanceepoch")"
		else debugmaintenancetime="time pending"; fi
		debugmaintenancestatus="$debugmaintenanceresult ($debugmaintenancedetail; $debugmaintenancetime)"
	fi
	Print_Info_Row "Maintenance" "$debugmaintenancestatus"
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	printf '╔═════════════════════ Logging ═════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Syslog" "$syslogloc"
	Print_Info_Row "Rotated Syslog" "$syslog1loc"
	if [ ! -e "$syslogloc" ]; then debugsyslogmodified="File missing"
	elif [ ! -r "$syslogloc" ]; then debugsyslogmodified="File unreadable"
	else debugsyslogmodified="$(date -r "$syslogloc" '+%d/%m/%Y %I:%M:%S %p' 2>/dev/null)" || debugsyslogmodified="Unavailable"; fi
	Print_Info_Row "Syslog File Modified" "$debugsyslogmodified"
	debuglogdisplay="${skynetloc}/history.db"
	Print_Info_Row "Skynet Log"       "$debuglogdisplay"
	SZ="$(History_Used_Size 2>/dev/null)" || SZ=""
	printf '║ └── %-16s │ %-82s ║\n' "Used/Total" "${SZ:-Not initialized} / ${logsize}MB"
	if debughistoryepoch="$(History_Read "SELECT value FROM meta WHERE key='collected';" 2>/dev/null)"; then
		debughistoryimport="$(Format_Threat_Feed_Time "$debughistoryepoch")"
	else debughistoryimport="Unavailable"; fi
	Print_Info_Row "Last History Import" "$debughistoryimport"
	debugcronstatus="0"
	Check_Cron || debugcronstatus="1"
	if Is_Enabled "$logmode"; then
		if printf '%s\n' "$checkcronjobs" | grep -qF 'sh /jffs/scripts/firewall collect #Skynet_collect#'; then debugcollectstatus="Scheduled"
		else debugcollectstatus="Schedule not found"; fi
		Print_Info_Row "History Collection" "$debugcollectstatus"
	fi
	if [ -n "$countrylist" ]; then
		countries="$countrylist"
		if [ "${#countries}" -gt 82 ]; then
			countries="$(printf '%.81s+' "$countries")"
		fi
		Print_Info_Row "Banned Countries" "$countries"
	fi
	[ -n "$customlisturl" ] && Print_Info_Row "Custom Filter URL" "$customlisturl"
	Generate_Blocked_Events
	Print_Info_Row "Monitor Span"      "$monitorspan"
	if Is_Enabled "$displaywebui" && Is_Enabled "$logmode"; then
		if [ -f "${skynetloc}/webui/stats.js" ]; then debugchartstatus="Ready"
		else debugchartstatus="Awaiting first refresh - select Refresh Stats in the WebUI"; fi
		Print_Info_Row "Chart Data" "$debugchartstatus"
	fi
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	passedtests="0"
	totaltests="18"
	Display_Header "6"
	debugneighbors="$TMP_DIR/debug-neighbors.$$"
	ip neigh 2>/dev/null \
	| grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3} ' \
	| sort -n -t . -k 1,1 -k 2,2 -k 3,3 -k 4,4 \
	> "$debugneighbors"
	Prepare_Client_Name_Data "$debugneighbors" || :
	while IFS=' ' read -r ipaddr _neighcommand _neighdevice _neighlabel macaddr state _neighrest; do
		Resolve_Client_Name

		if ! printf '%s\n' "$macaddr" | Is_MAC; then
			macaddr="Unknown"
			state="$(Red "$(printf '%-20s' Offline)")"
		elif [ "$state" = "STALE" ]; then
			state="$(Grn "$(printf '%-20s' Inactive)")"
		elif [ "$state" = "REACHABLE" ]; then
			state="$(Grn "$(printf '%-20s' Online)")"
		else
			state="$(Grn "$(printf '%-20s' "$state")")"
		fi

		printf '║ %-40s ║ %-16s ║ %-20s ║ %s ║\n' \
			"$localname" "$ipaddr" "$macaddr" "$state"
	done < "$debugneighbors"
	Clear_Client_Name_Data
	rm -f "$debugneighbors"
	unset "debugneighbors"
	printf '╚══════════════════════════════════════════╩══════════════════╩══════════════════════╩══════════════════════╝\n\n\n'
	Display_Header "7"
	printf "║ %-33s ║ " "Internet Connectivity"
	if Check_Connection >/dev/null 2>&1; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "WAN IP Address"
	publicip="$debugpublicip"
	# An upstream modem/NAT may legitimately assign a private WAN address.
	if printf '%s\n' "$publicip" | Is_IP && [ "$publicip" != "0.0.0.0" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Write Permission"
	if [ -w "${skynetloc}" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Config File"
	if [ -f "${skynetcfg}" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	debugfirewallstarthook="sh /jffs/scripts/firewall start skynetloc=${skynetloc} # Skynet"
	debugservicesstophook='sh /jffs/scripts/firewall persist # Skynet'
	debugserviceeventhook="case \"\$1:\$2\" in start:Skynet*) sh /jffs/scripts/firewall webui \"\$2\" ;; esac # Skynet"
	printf "║ %-33s ║ " "Firewall-Start Entry"
	if Check_Skynet_Hook /jffs/scripts/firewall-start "$debugfirewallstarthook"; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Services-Stop Entry"
	if Check_Skynet_Hook /jffs/scripts/services-stop "$debugservicesstophook"; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Service-Event Entry"
	if Check_Skynet_Hook /jffs/scripts/service-event "$debugserviceeventhook"; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	unset "debugfirewallstarthook" "debugservicesstophook" "debugserviceeventhook"
	printf "║ %-33s ║ " "Profile.add Entry"
	if grep -qE '^[[:space:]]*[^#].*# Skynet' /jffs/configs/profile.add; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "SWAP File"
	if Check_Swap; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"
	elif ! Swap_Required; then result="$(Grn "[Optional]")"; passedtests="$((passedtests + 1))"
	else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Cron Jobs"
	if [ "$debugcronstatus" = "0" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "NTP Sync"
	if [ "$(nvram get ntp_ready)" = "1" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	debugmessageloglevel="$(nvram get message_loglevel)"
	debugloglevel="$(nvram get log_level)"
	printf "║ %-33s ║ " "Log Level $debugmessageloglevel Settings"
	if [ "$debugmessageloglevel" -le "$debugloglevel" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	debugiptablesfail=""
	if Check_IPTables duplicates; then debugiptablespassed="1"; else debugiptablespassed="0"; debugiptablesfail="$fail"; fi
	printf "║ %-33s ║ " "Duplicate Rules In RAW"
	if [ "$checkrawduplicates" = "0" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "IPSets"
	debugipsetfail=""
	if Check_IPSets; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; debugipsetfail="$fail"; fi
	printf '%-80s ║\n' "$result"
	printf "║ %-33s ║ " "Firewall Rules"
	if [ "$debugiptablespassed" = "1" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
	printf '%-80s ║\n' "$result"
	fail="${debugipsetfail}${debugiptablesfail}"
	if Is_Enabled "$displaywebui"; then
		printf "║ %-33s ║ " "Local WebUI Files"
		[ -f "${skynetloc}/webui/skynet.asp" ] || localfail="${localfail}skynet.asp "
		# stats.js is generated data, not an installed application file. Its pending
		# state is shown above without reporting the same absent output twice.
		[ -f "${skynetloc}/webui/settings.js" ] || localfail="${localfail}settings.js "
		if [ -z "$localfail" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
		printf '%-80s ║\n' "$result"
		printf "║ %-33s ║ " "Mounted WebUI Files"
		Find_WebUI_Page "${skynetloc}/webui/skynet.asp" existing 2>/dev/null
		[ -f "/www/user/${MyPage}" ] || mountedfail="${mountedfail}skynet.asp "
		if Is_Enabled "$logmode" && [ -f "${skynetloc}/webui/stats.js" ] && [ ! -f "/www/user/skynet/stats.js" ]; then mountedfail="${mountedfail}stats.js "; fi
		[ -f "/www/user/skynet/settings.js" ] || mountedfail="${mountedfail}settings.js "
		if [ -z "$mountedfail" ]; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
		printf '%-80s ║\n' "$result"
		printf "║ %-33s ║ " "WebUI Navigation"
		if Check_WebUI_Menu; then result="$(Grn "[Passed]")"; passedtests="$((passedtests + 1))"; else result="$(Red "[Failed]")"; fi
		printf '%-80s ║\n' "$result"
	else
		totaltests="$((totaltests - 3))"
	fi
	printf '╠═══════════════════════════════════╩═══════════════════════════════════════════════════════════════════════╣\n'
	printf '║ %-105s ║\n' "${passedtests}/${totaltests} Tests Successful"
	printf '╚═══════════════════════════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	Display_Header "8"
	Display_Settings_Category "Updates & Lists" first
	printf '║ %-33s ║ %-80s ║\n' "Skynet Auto-Updates" "$(if Is_Enabled "$autoupdate"; then Grn "[Enabled]"; else Red "[Disabled]"; fi)"
	case "$banmalwareupdate" in
		daily) malwareupdatestatus="$(Grn "[Daily]")" ;;
		weekly) malwareupdatestatus="$(Grn "[Weekly]")" ;;
		*) malwareupdatestatus="$(Red "[Disabled]")" ;;
	esac
	printf '║ %-33s ║ %-80s ║\n' "Malware List Auto-Updates" "$malwareupdatestatus"
	Display_Settings_Category "Protection"
	case "$filtertraffic" in
		all) filtertrafficstatus="$(Grn "[Inbound & Outbound]")" ;;
		inbound) filtertrafficstatus="$(Ylow "[Inbound Only]")" ;;
		outbound) filtertrafficstatus="$(Ylow "[Outbound Only]")" ;;
		*) filtertrafficstatus="$(Red "[Unknown]")" ;;
	esac
	printf '║ %-33s ║ %-80s ║\n' "Traffic Filtering" "$filtertrafficstatus"
	printf '║ %-33s ║ %-80s ║\n' "Unban Private IPs" "$(if Is_Enabled "$unbanprivateip"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Import AiProtection Bans" "$(if Is_Enabled "$banaiprotect"; then Grn "[Enabled]"; else Red "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Secure Mode" "$(if Is_Enabled "$securemode"; then Grn "[Enabled]"; else Red "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "CDN Whitelisting" "$(if Is_Enabled "$cdnwhitelist"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	Display_Settings_Category "IoT Isolation"
	printf '║ %-33s ║ %-80s ║\n' "IoT WAN Blocking" "$(if Is_Enabled "$iotblocked"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "IoT Block Logging" "$(if Is_Enabled "$iotlogging"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	case "$iotports" in
		"") iotallowedstatus="$(Grn "[UDP 123 - NTP Default]")" ;;
		none) iotallowedstatus="$(Ylow "[None]")" ;;
		*)
			case "$iotproto" in udp) iotprotolabel="UDP" ;; tcp) iotprotolabel="TCP" ;; all) iotprotolabel="TCP & UDP" ;; *) iotprotolabel="Unknown" ;; esac
			iotportdisplay="$iotports"
			[ "${#iotportdisplay}" -le "55" ] || iotportdisplay="$(printf '%.54s+' "$iotportdisplay")"
			iotallowedstatus="$(Grn "[$iotprotolabel - $iotportdisplay]")"
		;;
	esac
	printf '║ %-33s ║ %-80s ║\n' "Allowed Internet Traffic" "$iotallowedstatus"
	Display_Settings_Category "Logging & Statistics"
	printf '║ %-33s ║ %-80s ║\n' "Logging" "$(if Is_Enabled "$logmode"; then Grn "[Enabled]"; else Red "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Invalid Packet Logging" "$(if Is_Enabled "$loginvalid"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Firewall Drop Logging" "$(if Is_Enabled "$logfirewall"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Log Size" "$(Grn "[${logsize}MB]")"
	printf '║ %-33s ║ %-80s ║\n' "Extended Statistics" "$(if Is_Enabled "$extendedstats"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Log Source" "$(if [ "$syslogmode" = "auto" ]; then Grn "[Automatic]"; else Ylow "[Custom]"; fi)"
	printf '║ %-33s ║ %-80s ║\n' "Country Lookup" "$(if Is_Enabled "$lookupcountry"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	Display_Settings_Category "Integration & Advanced"
	printf '║ %-33s ║ %-80s ║\n' "WebUI" "$(if Is_Enabled "$displaywebui"; then Grn "[Enabled]"; else Ylow "[Disabled]"; fi)"
	printf '╚═══════════════════════════════════╩═══════════════════════════════════════════════════════════════════════╝\n'
	if [ -n "$fail" ]; then echo;echo "[*] Rule Integrity Violation - [ ${fail}]"; unset fail; fi
	if [ -n "$localfail" ]; then echo;echo "[*] Local File Missing - [ ${localfail}]"; fi
	if [ -n "$mountedfail" ]; then echo;echo "[*] Mounted File Missing - [ ${mountedfail}]"; fi
	if [ "$3" = "extended" ]; then echo;echo; cat "$skynetcfg"; fi
	unset "malwareupdatestatus" "filtertrafficstatus" "iotallowedstatus" "iotprotolabel" "iotportdisplay" "localfail" "mountedfail"
	nocfg="1"
}

Debug_Generate_Stats() {
	if ! Is_Enabled "$logmode"; then
		echo "[*] Statistics Require Logging - To Enable Use ( sh $0 settings logmode enable )"
		return 2
	fi
	Check_Lock "$@" || return 1
	case "$3" in reset) Purge_Logs "all" || return 1 ;; *) Refresh_History "all" ;; esac
	if Addon_API_Supported; then
		if Is_Enabled "$displaywebui"; then
			if [ "$3" = "reset" ]; then
				Reset_Statistics || return 1
				echo "[i] Stat Data Reset"
			fi
			echo "[i] Generating Stats For WebUI"
			Generate_Stats || return 1
			if [ "${historyrefreshfailed:-0}" = "1" ]; then echo "[i] Statistics Generated From Saved History"; fi
			return 0
		else
			echo "[*] WebUI Is Currently Disabled - To Enable Use ( sh $0 settings webui enable )"
			return 1
		fi
	else
		return 1
	fi
}

Debug_Clean() {
	if [ -f "${skynetloc}/history.db" ]; then
		Archive_Block_Logs || return 1
		echo "[i] History Collected - Syslog Retention Is Managed By The Logger"
		return 0
	fi
	echo "[i] Cleaning Syslog Entries"
	Purge_Logs "all"
	sed -i '\~Skynet: \[%\] ~d' "$syslog1loc" "$syslogloc" 2>/dev/null
	echo "[i] Complete!"
	echo
	nolog="2"
	nocfg="1"
}

Debug_Swap() {
	case "$3" in
		install)
			Check_Lock "$@" || return 1
			Maintain_Script_Hooks firewall-start services-stop service-event post-mount unmount || { echo "[*] Failed To Maintain Script Hooks"; echo; exit 1; }
			swaplocation="$(Active_Swap_Path)"
			if [ -z "$swaplocation" ] && ! Check_Swap; then
				Manage_Device || return 1
				Create_Swap || return 1
				nolog="2"
			else
				echo "[*] Pre-existing SWAP File Detected - Exiting!"
			fi
		;;
		uninstall)
			Check_Lock "$@" || return 1
			if [ -z "$swaplocation" ] || [ ! -e "$swaplocation" ]; then swaplocation="$(Active_Swap_Path)"; fi
			Remove_Swap || return 1
			nolog="2"
		;;
		*)
			Command_Not_Recognized
		;;
	esac
}

Backup_History_Database() {
	# SQLite creates a consistent snapshot even if another reader is active.
	# The short log lock prevents collection while the backup is being captured.
	backuphistorylock="${log_lock_held:-0}"
	[ ! -L "${skynetloc}/history.db" ] && [ ! -L "$1" ] || return 1
	Acquire_Log_Lock || return 1
	backuphistorystatus="0"
	printf '.bail on\n.timeout 5000\n.backup "%s"\n' "$1" \
		| History_SQLite -batch "${skynetloc}/history.db" >/dev/null || backuphistorystatus="1"
	[ "$backuphistorylock" = "1" ] || Release_Log_Lock
	return "$backuphistorystatus"
}

Validate_History_Backup() {
	# Treat uploaded SQLite schemas as untrusted data. Views, triggers and virtual
	# tables are not part of the history contract and must never execute on restore.
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	backuphistorycheck="$(History_SQLite -readonly -batch "$1" "PRAGMA trusted_schema=OFF; PRAGMA user_version; PRAGMA integrity_check;
SELECT count(*) FROM sqlite_master WHERE (type='table' AND name IN ('events','hours','meta','cursors','sqlite_sequence') AND upper(sql) NOT LIKE '%VIRTUAL%') OR (type='index' AND tbl_name IN ('events','hours','meta','cursors'));
SELECT count(*) FROM sqlite_master;")" || return 1
	printf '%s\n' "$backuphistorycheck" | awk 'NR==1 && $0!="1" {bad=1} NR==2 && $0!="ok" {bad=1} NR==3 {allowed=$1} NR==4 && $1!=allowed {bad=1} END {exit bad || NR!=4}' || return 1
	# Do not query named objects until the schema check has rejected views and
	# triggers. A valid-looking column list alone does not make a table safe.
	backuphistorycheck="$(History_SQLite -readonly -batch "$1" "PRAGMA trusted_schema=OFF;
SELECT value FROM meta WHERE key='active';
SELECT id,ts,kind,src,dst,proto,sport,dport,len,inif,outif,mac,flags,icmp_type,icmp_code FROM events LIMIT 0;
SELECT hour,kind,hits,bytes FROM hours LIMIT 0;
SELECT identity,position,anchor_size,anchor,checked FROM cursors LIMIT 0;")" || return 1
	[ "$backuphistorycheck" = "1" ] || return 1
	backuphistoryinvalid="$(History_SQLite -readonly -batch "$1" "PRAGMA trusted_schema=OFF;
SELECT 'invalid' FROM events WHERE typeof(id)!='integer' OR typeof(ts)!='integer' OR ts<0 OR typeof(kind)!='integer' OR kind NOT IN (1,2,3,4,5) OR typeof(src)!='integer' OR src<0 OR src>4294967295 OR typeof(dst)!='integer' OR dst<0 OR dst>4294967295 OR typeof(proto)!='integer' OR proto<0 OR proto>255 OR (sport IS NOT NULL AND (typeof(sport)!='integer' OR sport<0 OR sport>65535)) OR (dport IS NOT NULL AND (typeof(dport)!='integer' OR dport<0 OR dport>65535)) OR typeof(len)!='integer' OR len<0 OR typeof(flags)!='integer' OR flags<0 OR flags>255 LIMIT 1;
SELECT 'invalid' FROM hours WHERE typeof(hour)!='integer' OR hour<0 OR typeof(kind)!='integer' OR kind NOT IN (1,2,3,4,5) OR typeof(hits)!='integer' OR hits<0 OR typeof(bytes)!='integer' OR bytes<0 LIMIT 1;
SELECT 'invalid' FROM sqlite_sequence WHERE name!='events' OR typeof(seq)!='integer' OR seq<0 LIMIT 1;
SELECT 'invalid' FROM cursors WHERE typeof(position)!='integer' OR position<0 OR typeof(anchor_size)!='integer' OR anchor_size<0 OR anchor_size>256 OR typeof(checked)!='integer' OR checked<0 LIMIT 1;")" || return 1
	[ -z "$backuphistoryinvalid" ]
}

Resolve_Backup_Point() {
	# Only generated IDs are accepted, never browser-supplied paths. The digest
	# distinguishes archives created in the same second and binds an ID to content.
	if [ "$1" = latest ]; then backuplocation="${skynetloc}/Skynet-Backup.tar.gz"
	else
		backupidepoch="${1%%-*}"; backupidhash="${1#*-}"
		case "$backupidepoch" in ""|*[!0-9]*) return 2 ;; esac
		case "$backupidhash" in ""|*[!0-9a-f]*) return 2 ;; esac
		[ "${#backupidepoch}" -le 12 ] && [ "${#backupidhash}" = 32 ] || return 2
		[ ! -L "${skynetloc}/backups" ] || return 2
		backuplocation="${skynetloc}/backups/Skynet-Backup-$1.tar.gz"
	fi
	[ -s "$backuplocation" ] && [ ! -L "$backuplocation" ] || return 2
}

List_Backup_Points() {
	[ ! -L "${skynetloc}/backups" ] || return 1
	backuplisttmp="$TMP_DIR/backup-point-list.$$"
	for backuplistfile in "${skynetloc}/backups/Skynet-Backup-"*.tar.gz; do
		backuplistid="${backuplistfile##*/Skynet-Backup-}"; backuplistid="${backuplistid%.tar.gz}"
		if Resolve_Backup_Point "$backuplistid"; then printf '%s\n' "$backuplistid"; fi
	done | sort -t- -k1,1nr > "$backuplisttmp" || return 1
	# Timestamp ties and clock corrections must not displace the archive that
	# creation actually published. Hard links identify it without reading data;
	# copy-only filesystems compare only points with the matching creation time.
	backuplistlatest=""
	if Resolve_Backup_Point latest; then
		backuplistlatest="latest"
		backuplistcurrent="$backuplocation"
		backuplisttime="$(date -r "$backuplistcurrent" +%s)" || return 1
		while IFS= read -r backuplistid; do
			[ "${backuplistid%%-*}" = "$backuplisttime" ] || continue
			Resolve_Backup_Point "$backuplistid" || continue
			if [ "$backuplocation" -ef "$backuplistcurrent" ] || cmp -s "$backuplocation" "$backuplistcurrent"; then
				backuplistlatest="$backuplistid"
				break
			fi
		done < "$backuplisttmp"
		printf '%s\n' "$backuplistlatest" || return 1
	fi
	# Include a legacy latest archive even when dated points already exist.
	awk -v latest="$backuplistlatest" '$0 != latest' "$backuplisttmp"
	backupliststatus="$?"
	rm -f "$backuplisttmp"
	return "$backupliststatus"
}

Preserve_Backup_Point() {
	[ -s "$1" ] && [ ! -L "$1" ] && [ ! -L "${skynetloc}/backups" ] || return 1
	mkdir -p "${skynetloc}/backups" && chmod 700 "${skynetloc}/backups" || return 1
	backuppointepoch="$(date -r "$1" +%s)" || return 1
	backuppointhash="$(md5sum "$1")" || return 1
	backuppointid="$backuppointepoch-${backuppointhash%% *}"
	backuppointfile="${skynetloc}/backups/Skynet-Backup-$backuppointid.tar.gz"
	if [ -e "$backuppointfile" ] || [ -L "$backuppointfile" ]; then
		[ ! -L "$backuppointfile" ] && cmp -s "$1" "$backuppointfile"
		return "$?"
	fi
	# Hard links retain a point without copying the latest archive's data blocks.
	# Filesystems without hard links use a checked, same-directory atomic copy.
	# Record ownership before publishing so exit cleanup can undo an interruption.
	if [ "${backupcreateactive:-0}" = "1" ]; then backupnewpoint="$backuppointfile"; fi
	if ! ln "$1" "$backuppointfile" 2>/dev/null; then
		backuppointtmp="$backuppointfile.tmp.$$"
		cp -p "$1" "$backuppointtmp" && mv -f "$backuppointtmp" "$backuppointfile" || return 1
	fi
}

Finish_Backup_Publication() {
	# The same-filesystem rename consumes backuptmp when publication commits.
	# Before that boundary, discard only the point created by this attempt.
	if [ -n "$backupnewpoint" ] && [ -e "$backuptmp" ]; then
		rm -f "$backupnewpoint" || return 1
	fi
	backupcreateactive="0"
	backupnewpoint=""
}

Prune_Backup_Points() {
	List_Backup_Points > "$TMP_DIR/backup-points" || return 1
	backuppointcount=0
	while IFS= read -r backuppruneid; do
		backuppointcount=$((backuppointcount + 1))
		[ "$backuppointcount" -gt 3 ] || continue
		Resolve_Backup_Point "$backuppruneid" || return 1
		rm -f "$backuplocation" || return 1
		if [ "$(readlink "/www/user/skynet/backup-$backuppruneid.cab")" = "$backuplocation" ]; then
			rm -f "/www/user/skynet/backup-$backuppruneid.cab" || return 1
		fi
	done < "$TMP_DIR/backup-points"
}

Debug_Backup() {
	Check_Lock "$@" || return 1
	Require_Running
	Require_Time
	Refresh_History
	echo "[i] Saving Changes"
	Require_Save_IPSets
	echo "[i] Backing Up Skynet Related Files"
	echo
	set -- skynet.ipset skynet.cfg
	[ ! -f "$skynetevents" ] || set -- "$@" events.log
	[ ! -f "$skynetrules" ] || set -- "$@" skynet.rules
	[ ! -d "${skynetloc}/lists" ] || set -- "$@" lists
	# BusyBox tar has one working directory for the entire archive. Stage the
	# selected files beside the consistent SQLite snapshot in private RAM storage.
	mkdir -m 700 "$TMP_DIR/backup" || return 1
	for backupfile in "$@"; do
		cp -a "${skynetloc}/$backupfile" "$TMP_DIR/backup/" || { Log error "Unable To Stage Backup Files"; return 1; }
	done
	# Validate protection data independently of the optional history snapshot.
	Validate_Backup_Data "$TMP_DIR/backup" || { Log error "Backup Data Failed Restore Validation - Existing Backups Retained"; return 1; }
	if History_Ready && Backup_History_Database "$TMP_DIR/backup/history.db" \
		&& Validate_History_Backup "$TMP_DIR/backup/history.db"; then
		set -- "$@" history.db
	else
		rm -f "$TMP_DIR/backup/history.db" || return 1
		Log info -s "History Backup Skipped - Backing Up Protection And Settings"
	fi
	backuptmp="${skynetloc}/Skynet-Backup.tar.gz.tmp.$$"
	if [ -e "${skynetloc}/Skynet-Backup.tar.gz" ]; then
		Preserve_Backup_Point "${skynetloc}/Skynet-Backup.tar.gz" || { Log error "Unable To Retain Previous Backup"; return 1; }
	fi
	# Publish only a complete archive; failed writes never replace a good backup.
	if ! tar -czf "$backuptmp" -C "$TMP_DIR/backup" "$@" \
		|| ! Validate_Backup_Archive "$backuptmp" || ! chmod 600 "$backuptmp"; then
		rm -f "$backuptmp"
		Log error "Failed To Create Backup"; echo; return 1
	fi
	backupnewpoint=""
	backupcreateactive="1"
	if ! Preserve_Backup_Point "$backuptmp" || ! mv -f "$backuptmp" "${skynetloc}/Skynet-Backup.tar.gz"; then
		if Finish_Backup_Publication; then rm -f "$backuptmp"
		else Log error "Failed To Remove Unpublished Backup Point - Candidate Retained ($backuptmp)"; fi
		Log error "Failed To Create Backup"; echo; return 1
	fi
	Finish_Backup_Publication || return 1
	Prune_Backup_Points || Log info -s "Backup Saved - Old Restore Points Retained"
	echo
	echo "[i] Backup Saved To ${skynetloc}/Skynet-Backup.tar.gz"
	echo "[i] Copy This File To A Safe Location"
	Queue_Action success system update backup archive "Skynet-Backup-$backuppointid.tar.gz" "" \
		|| Log error -s "Failed To Queue Backup Action"
	return 0
}

Validate_Backup_Archive() {
	# Accept only regular data files and directories in the backup contract.
	# Reject links before extraction, including hard links and traversal paths.
	# BusyBox lists hard links with a regular-file prefix followed by " -> ".
	tar -tzf "$1" > "$TMP_DIR/backup-names.$$" 2>/dev/null \
		&& tar -tvzf "$1" > "$TMP_DIR/backup-types.$$" 2>/dev/null || return 1
	awk '
		/^skynet\.(cfg|ipset|log|rules)$/ || /^events\.log$/ || /^history\.db$/ {next}
		/^lists\/$/ || /^lists\/[A-Za-z0-9_.\/-]+$/ {
			if ($0 ~ /(^|\/)\.\.?(\/|$)/ || $0 ~ /\/\//) exit 1
			next
		}
		{exit 1}
	' "$TMP_DIR/backup-names.$$" \
		&& awk '(substr($0,1,1) != "-" && substr($0,1,1) != "d") || / -> / {exit 1}' "$TMP_DIR/backup-types.$$" \
		&& grep -qxF skynet.cfg "$TMP_DIR/backup-names.$$" \
		&& grep -qxF skynet.ipset "$TMP_DIR/backup-names.$$"
}

Validate_Backup_Data() {
	backupvalidate="$1"
	if [ -f "$backupvalidate/history.db" ]; then Validate_History_Backup "$backupvalidate/history.db" || return 1; fi
	# Config is sourced on startup. Accept only generated quoted assignments;
	# dollars, backticks, quotes and backslashes must be escaped within values.
	awk '
		BEGIN {
			n=split("model localver swaplocation blacklist1count blacklist2count customlisturl customlist2url banmalwarelastupdated countrylist excludelists autoupdate banmalwareupdate banmalwarehour forcebanmalwareupdate filtertraffic unbanprivateip banaiprotect securemode cdnwhitelist iotblocked iotlogging iotports iotproto logmode loginvalid logfirewall logsize extendedstats syslogmode syslogloc syslog1loc lookupcountry displaywebui fastswitch", keys, " ")
			for(i=1;i<=n;i++) allowed[keys[i]]=1
		}
		/^[[:space:]]*(#|$)/ {next}
		! /^[A-Za-z_][A-Za-z0-9_]*=".*"$/ {exit 1}
		{
			key=$0; sub(/=.*/, "", key); if(!allowed[key] || seen[key]++) exit 1
			sub(/^[^=]+="/, ""); sub(/"$/, "")
			for (i=1;i<=length($0);i++) {
				c=substr($0,i,1)
				if(c=="\\") {i++; if(i>length($0) || index("\\\"$`",substr($0,i,1))==0) exit 1}
				else if(index("\"$`",c)) exit 1
			}
		}
	' "$backupvalidate/skynet.cfg" || return 1
	backupdataversion="$(sed -n 's/^localver="\(.*\)"$/\1/p' "$backupvalidate/skynet.cfg")"
	case "$backupdataversion" in v8.*|v9.*) ;; *) return 1 ;; esac
	case "$backupdataversion" in v9.*) [ -f "$backupvalidate/skynet.rules" ] || return 1 ;; esac
	awk -v version="$backupdataversion" '
		function reject() {bad=1; exit 1}
		# IPSet save quotes comments and escapes embedded quotes/backslashes.
		# Parse those separately from legacy per-entry numeric metadata.
		function valid_tail(text, key, value, i, char, count, closed) {
			while (text != "") {
				sub(/^[[:space:]]+/, "", text)
				if (text == "") return 1
				if (text !~ /^[a-z]+[[:space:]]+/) return 0
				key=text; sub(/[[:space:]].*/, "", key)
				sub(/^[a-z]+[[:space:]]+/, "", text)
				if (key == "comment") {
					if (substr(text,1,1) != "\"") return 0
					count=0; closed=0
					for (i=2;i<=length(text);i++) {
						char=substr(text,i,1)
						if (char == "\"") {closed=1; break}
						if (char == "\\") {i++; if (i>length(text) || index("\\\"",substr(text,i,1))==0) return 0}
						if (++count>255) return 0
					}
					if (!closed) return 0
					text=substr(text,i+1)
					if (text != "" && text !~ /^[[:space:]]/) return 0
				} else {
					value=text; sub(/[[:space:]].*/, "", value)
					if (key ~ /^(packets|bytes|timeout|skbqueue)$/) {if (value !~ /^[0-9]+$/) return 0}
					else if (key == "skbmark") {if (value !~ /^0x[0-9a-fA-F]+(\/0x[0-9a-fA-F]+)?$/) return 0}
					else if (key == "skbprio") {if (value !~ /^[0-9a-fA-F]+:[0-9a-fA-F]+$/) return 0}
					else return 0
					text=substr(text,length(value)+1)
				}
			}
			return 1
		}
		$1 != "create" && $1 != "add" {reject()}
		$2 !~ /^Skynet-(Blacklist|BlockedRanges|Whitelist|WhitelistDomains|IOT|Master|MasterWL)$/ {reject()}
		$2 == "Skynet-WhitelistDomains" && version !~ /^v8\./ {reject()}
		NF < 3 {reject()}
		$1 == "create" {
			if (($2 ~ /^Skynet-Master/ && $3 != "list:set") \
				|| ($2 ~ /^Skynet-(Blacklist|WhitelistDomains)$/ && $3 != "hash:ip") \
				|| ($2 !~ /^Skynet-Master/ && $2 !~ /^Skynet-(Blacklist|WhitelistDomains)$/ && $3 != "hash:net")) reject()
			if (created[$2]++) reject()
			capacity[$2]=$3 == "list:set" ? 8 : 65536
			for(i=4;i<=NF;i++) {
				if ($i == "family") {i++; if ($i != "inet") reject()}
				else if ($i ~ /^(hashsize|maxelem|timeout|size|bucketsize|netmask)$/) {
					option=$i; i++
					if ($i !~ /^[0-9]+$/ || ($i == 0 && option != "timeout")) reject()
					if (option == "netmask" && $i > 32) reject()
					if (option == "maxelem" || option == "size") capacity[$2]=$i
				}
				else if ($i ~ /^(comment|counters|skbinfo|forceadd)$/) continue
				else reject()
			}
		}
		$1 == "add" {
			if (!created[$2] || ++entries[$2] > capacity[$2]) reject()
			if ($2 ~ /^Skynet-Master/ && $3 !~ /^Skynet-(Blacklist|BlockedRanges|Whitelist|WhitelistDomains|IOT)$/) reject()
			if ($2 == "Skynet-Blacklist" && index($3,"/")) reject()
			tail=$0; sub(/^[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+/, "", tail)
			if (!valid_tail(tail)) reject()
		}
		END {
			if (bad || !created["Skynet-Blacklist"] || !created["Skynet-BlockedRanges"] \
				|| !created["Skynet-Whitelist"] || !created["Skynet-IOT"]) exit 1
		}
	' "$backupvalidate/skynet.ipset" || return 1
	awk '$1 == "add" && $2 !~ /^Skynet-Master/ {print $3}' "$backupvalidate/skynet.ipset" > "$TMP_DIR/backup-addresses.$$" || return 1
	[ ! -s "$TMP_DIR/backup-addresses.$$" ] \
		|| Normalize_IPSet_Entries any < "$TMP_DIR/backup-addresses.$$" > "$TMP_DIR/backup-normalized.$$" || return 1
	if [ -f "$backupvalidate/skynet.rules" ]; then
		Validate_Rule_Registry "$backupvalidate/skynet.rules" || return 1
		awk -F "\t" '$4 == "asn" || $4 == "import" {print $4 " " $10}' "$backupvalidate/skynet.rules" > "$TMP_DIR/backup-sidecars.$$" || return 1
		while read -r backupdatatype backupdataname; do
			Validate_Rule_Data_File "$backupvalidate/lists/rules/data/$backupdataname" "$backupdatatype" \
				&& Validate_Rule_Data_Reference "$backupdatatype" "$backupdataname" "$backupvalidate/lists/rules/data/$backupdataname" || return 1
		done < "$TMP_DIR/backup-sidecars.$$"
	fi
}

Restore_Backup_Policy() {
	# Separate work directories keep failed candidate sidecars out of recovery.
	# Nested domain transactions must finish before their parent restores files.
	mkdir -m 700 "$backuprestoredir/$1" || return 1
	TMP_DIR="$backuprestoredir/$1"
	unset customclientlistloaded clientcontextloaded rulevalidationactive rulevalidatedfiles
	backuprestoreresult="0"
	if ! Load_Config fresh || ! Restore_Startup_Policy; then
		backuprestoreresult="1"
	elif ! Ensure_Startup_Runtime || ! Write_Config; then
		backuprestoreresult="1"
	fi
	if [ "${domaintransactionactive:-0}" = "1" ]; then
		Rollback_Domain_Rule_Update || backuprestoreresult="1"
	fi
	TMP_DIR="$backuprestoretmp"
	return "$backuprestoreresult"
}

Rollback_Backup_Restore() {
	trap '' INT TERM
	backuprestoreactive="0"
	backuprestorestatus="0"
	if ! Acquire_Log_Lock; then
		backuprestorepreserve="1"
		Log error -s "Unable To Lock Firewall History - Recovery Files Retained ($backuprestoredir/old)"
		return 1
	fi
	# Copy rather than move the originals: a later kernel or filesystem failure
	# must leave a complete recovery copy, not only the components still pending.
	for backupitem in $backupreplaced; do
		if ! rm -rf "${skynetloc:?}/$backupitem"; then backuprestorestatus="1"; continue; fi
		if [ -e "$backuprestoredir/old/$backupitem" ] || [ -L "$backuprestoredir/old/$backupitem" ]; then
			cp -a "$backuprestoredir/old/$backupitem" "${skynetloc}/$backupitem" || backuprestorestatus="1"
		fi
	done
	Release_Log_Lock
	if [ "$backuprestorestatus" = "0" ] && [ "$backuprestoretouched" = "1" ]; then
		if ! rm -f "$STARTUP_READY" || ! Unload_Skynet_Firewall_Rules || ! Unload_IPSets; then backuprestorestatus="1"
		elif [ "$backuprestorewasactive" = "1" ]; then
			Restore_Backup_Policy recovery || backuprestorestatus="1"
		else
			# A failed candidate may already have installed schedules and a page.
			# Return a previously stopped installation to its stopped runtime.
			if ! Load_Config fresh || ! Publish_Domain_Dnsmasq_Config \
				|| ! Unload_Cron all || ! Uninstall_WebUI_Page; then backuprestorestatus="1"; fi
		fi
	fi
	if [ "$backuprestorestatus" = "0" ] && { [ "$backuprestoretouched" = "0" ] || [ "$backuprestorewasactive" = "0" ]; }; then
		# Restore the old gates if policy was untouched or the old runtime was
		# stopped. Active policy recovery publishes its own fresh ready marker.
		for backupmarker in "$STARTUP_PENDING" "$STARTUP_READY"; do
			if [ -f "$backuprestoredir/markers/${backupmarker##*/}" ]; then
				cp -p "$backuprestoredir/markers/${backupmarker##*/}" "$backupmarker" || backuprestorestatus="1"
			else
				rm -f "$backupmarker" || backuprestorestatus="1"
			fi
		done
	fi
	if [ "$backuprestorestatus" != "0" ]; then
		backuprestorepreserve="1"
		Log error -s "Backup Recovery Failed - Previous Files Retained ($backuprestoredir/old)"
	else
		rm -rf "$backuprestoredir" || backuprestorestatus="1"
	fi
	return "$backuprestorestatus"
}

Debug_Restore() {
	Check_Lock "$@" || return 1
	nocfg="1"
	nolog="2"
	backuplocation="${skynetloc}/Skynet-Backup.tar.gz"
	if [ -n "$3" ]; then Resolve_Backup_Point "$3" || { echo "[*] Backup Point Not Found"; return 2; }; fi
	# A WebUI confirmation applies only to the archive displayed to that user.
	# Check under the state lock so another backup cannot replace it mid-restore.
	# This CLI worker receives the exported selection from Apply_WebUI_Restore.
	# shellcheck disable=SC2031
	if [ "${SKYNET_ACTION_ORIGIN:-}" = "webui" ]; then
		Resolve_Backup_Point "$SKYNET_BACKUP_ID" || { echo "[*] Backup Point Not Found - Reload Backup Details"; return 2; }
		case "$SKYNET_BACKUP_CREATED" in ""|0|*[!0-9]*) echo "[*] Backup Confirmation Is Missing"; return 2 ;; esac
		if [ ! -s "$backuplocation" ] || [ -L "$backuplocation" ] \
			|| [ "$(date -r "$backuplocation" +%s)" != "$SKYNET_BACKUP_CREATED" ]; then
			echo "[*] Backup Has Changed Or Is Unavailable - Reload Backup Details"; return 2
		fi
	fi
	backuprestoreid="${3:-latest}"
	# The selected ID belongs to this worker's inherited environment.
	# shellcheck disable=SC2031
	[ "${SKYNET_ACTION_ORIGIN:-}" != "webui" ] || backuprestoreid="$SKYNET_BACKUP_ID"
	if [ "$backuprestoreid" != latest ]; then
		backuprestorehash="$(md5sum "$backuplocation")" || return 1
		if [ "${backuprestorehash%% *}" != "${backuprestoreid#*-}" ]; then
			echo "[*] Backup Point Content Has Changed - Restore Rejected"; return 2
		fi
	fi
	if [ ! -f "$backuplocation" ]; then
		Prompt_Typed "backuplocation" "Location" "[*] Skynet Backup Doesn't Exist In Expected Path, Please Provide Location"
		if [ ! -f "$backuplocation" ]; then
			echo "[*] Skynet Backup Doesn't Exist In Specified Path - Exiting"
			echo; exit 2
		fi
	fi
	backuprestorename="${backuplocation##*/}"
	echo "[i] Restoring Skynet Backup"
	echo
	Validate_Backup_Archive "$backuplocation" || { echo "[*] Backup Archive Is Invalid Or Contains Unsupported Files"; return 2; }
	backuprestoredir="${skynetloc}/.restore.$$"
	mkdir -m 700 "$backuprestoredir" "$backuprestoredir/new" "$backuprestoredir/old" || return 1
	# Extract away from live data. Existing action history is never rolled back.
	if ! tar -xzf "$backuplocation" -C "$backuprestoredir/new" \
		|| ! Validate_Backup_Data "$backuprestoredir/new"; then
		rm -rf "$backuprestoredir"
		echo "[*] Backup Data Is Invalid - Existing Installation Retained"
		return 2
	fi
	if [ "${SKYNET_ACTION_ORIGIN:-}" = "webui" ] \
		&& ! grep -qxF 'displaywebui="enabled"' "$backuprestoredir/new/skynet.cfg"; then
		rm -rf "$backuprestoredir"
		echo "[*] This Backup Disables The WebUI - Restore It Through SSH"; return 2
	fi
	Refresh_History
	backuprestorewasactive="0"
	if Check_IPSets; then
		backuprestorewasactive="1"
		Save_IPSets || { rm -rf "$backuprestoredir"; return 1; }
	else
		backuprestoresets="$(ipset -n list 2>/dev/null)" || { rm -rf "$backuprestoredir"; return 1; }
		if printf '%s\n' "$backuprestoresets" | grep -q '^Skynet-'; then
			echo "[*] Existing IPSet Topology Is Incomplete - Repair Skynet Before Restoring A Backup"
			rm -rf "$backuprestoredir"
			return 1
		fi
	fi
	# Keep every previous component until synchronous policy and integration
	# checks complete. An interrupted restore follows the same recovery path.
	# Preserve volatile gates before even the first marker write can fail.
	mkdir -m 700 "$backuprestoredir/markers" || { rm -rf "$backuprestoredir"; return 1; }
	for backupmarker in "$STARTUP_PENDING" "$STARTUP_READY"; do
		if [ -e "$backupmarker" ] && ! cp -p "$backupmarker" "$backuprestoredir/markers/"; then
			rm -rf "$backuprestoredir"
			return 1
		fi
	done
	backuprestoretmp="$TMP_DIR"
	backuprestoretouched="0"
	backuprestoreactive="1"
	backupreplaced=""
	backupstatus="0"
	if ! Acquire_Log_Lock; then backuprestoreactive="0"; rm -rf "$backuprestoredir"; return 1; fi
	trap '' INT TERM
	# Mark replacement before moving any authoritative files. Concurrent starts
	# must wait on the state lock even while the previous sets are still intact.
	if ! rm -f "$STARTUP_READY" || ! : > "$STARTUP_PENDING" || ! chmod 600 "$STARTUP_PENDING"; then
		Release_Log_Lock
		Rollback_Backup_Restore || Log error -s "Failed To Restore Startup State After Backup Preparation Failure"
		Set_Cleanup_Traps
		return 1
	fi
	for backupitem in skynet.cfg skynet.ipset skynet.log skynet.rules lists history.db; do
		if { [ -e "${skynetloc}/$backupitem" ] || [ -L "${skynetloc}/$backupitem" ]; } && ! mv "${skynetloc}/$backupitem" "$backuprestoredir/old/$backupitem"; then backupstatus="1"; break; fi
		backupreplaced="$backupitem $backupreplaced"
		if [ -e "$backuprestoredir/new/$backupitem" ] && ! mv "$backuprestoredir/new/$backupitem" "${skynetloc}/$backupitem"; then backupstatus="1"; break; fi
	done
	Release_Log_Lock
	if [ "$backupstatus" = "0" ]; then
		backuprestoretouched="1"
		if ! Unload_Skynet_Firewall_Rules || ! Unload_IPSets || ! Restore_Backup_Policy candidate; then backupstatus="1"; fi
	fi
	if [ "$backupstatus" != "0" ]; then
		if Rollback_Backup_Restore; then echo "[*] Backup Restore Failed - Previous Data And Policy Restored"; fi
		Set_Cleanup_Traps
		return 1
	fi
	backuprestoreactive="0"
	Set_Cleanup_Traps
	rm -rf "$backuprestoredir" || return 1
	echo
	echo "[i] Backup Restored"
	Queue_Action success system restore backup archive "$backuprestorename" "Configuration and firewall data restored" \
		|| Log error -s "Failed To Queue Restore Action"
	return 0
}

Debug_Run() {
	Check_Lock "$@" || return 1
	func="$3"
	# Remove debug, run and the function name while retaining function arguments.
	shift 3

	# Only named functions defined by this script may be invoked.
	if grep -qE "^[[:space:]]*${func}[[:space:]]*\(\)" "$0"; then
		# Display the exact function invocation.
		if [ $# -gt 0 ]; then
			echo "[i] Running function ${func}() with args: $*"
		else
			echo "[i] Running function ${func}()"
		fi
		echo

		# Call it with those args
		if "$func" "$@"; then
			echo
			echo "[i] ${func}() completed successfully"
		else
			code=$?
			echo
			echo "[!] ${func}() failed with exit code $code"
			commandfailed="$code"
		fi
	else
		echo "[!] Function ${func}() does not exist"
		commandfailed="2"
	fi
}

Debug_Unknown() {
	Command_Not_Recognized
}

Dispatch_Debug() {
	case "$2" in
		watch) Debug_Watch "$@" ;;
		info) Debug_Info "$@" ;;
		genstats) Debug_Generate_Stats "$@" ;;
		clean) Debug_Clean "$@" ;;
		swap) Debug_Swap "$@" ;;
		backup) Debug_Backup "$@" ;;
		restore) Debug_Restore "$@" ;;
		run) Debug_Run "$@" ;;
		*) Debug_Unknown "$@" ;;
	esac
}

Dispatch_Stats() {
	Run_Stats "$@"
}

Copy_Install_Data() {
	# Keep the original installation usable until the new config and startup
	# hook are published. Retain it for recovery even after a successful move.
	installtarget="$1"
	[ -n "$skynetloc" ] && [ -d "$skynetloc" ] || return 0
	[ "$skynetloc" -ef "$installtarget" ] && return 0
	for installitem in skynet.log events.log skynet.ipset skynet.rules lists backups Skynet-Backup.tar.gz; do
		[ -e "$skynetloc/$installitem" ] || [ -L "$skynetloc/$installitem" ] || continue
		cp -a "$skynetloc/$installitem" "$installtarget/" || {
			echo "[*] Unable To Copy $installitem - Original Installation Retained"
			return 1
		}
	done
	if [ -f "$skynetloc/history.db" ]; then
		installhistorytmp="$installtarget/history.db.tmp.$$"
		if ! Backup_History_Database "$installhistorytmp" || ! Validate_History_Backup "$installhistorytmp" \
			|| ! chmod 600 "$installhistorytmp" || ! mv -f "$installhistorytmp" "$installtarget/history.db"; then
			rm -f "$installhistorytmp"
			echo "[*] Unable To Copy Firewall History - Original Installation Retained"
			return 1
		fi
	fi
	echo "[i] Previous Installation Files Retained At $skynetloc"
}

Dispatch_Install() {
	Check_Lock "$@" || return 1
	localver="$(Filter_Version < "$0")"
	if ! ipset -v 2>/dev/null | grep -qE 'v6|v7'; then
		echo "[*] IPSet Version Not Supported - Please Update To Latest Firmware"
		echo; exit 1
	fi
	if [ "$(nvram get jffs2_scripts)" != "1" ]; then
		nvram set jffs2_scripts=1
		nvram commit
		forcereboot=1
	fi
	if [ "$(nvram get fw_enable_x)" != "1" ]; then
		nvram set fw_enable_x=1
		nvram commit
	fi
	if [ "$(nvram get fw_log_x)" != "drop" ] && [ "$(nvram get fw_log_x)" != "both" ]; then
		nvram set fw_log_x=drop
		nvram commit
	fi
	if nvram get wan0_ipaddr | Is_PrivateIP; then
		echo "[*] Private IP Detected - Please Put Your Modem In Bridge Mode / Disable CG-NAT"
		echo
	fi
	echo "[i] Installing Skynet $(Filter_Version < "$0")"
	echo
	Manage_Device || return 1
	mkdir -p "${device}/skynet" || return 1
	echo
	while true; do
		Show_Menu "Please Select Traffic Filter Mode" \
			"All - (Recommended)" \
			"Inbound" \
			"Outbound" \
			"Exit"
		Prompt_Input "1-3" mode1
		case "${mode1:?}" in
			1)
				echo "[i] All Traffic Selected"
				filtertraffic="all"
				break
			;;
			2)
				echo "[i] Inbound Traffic Selected"
				filtertraffic="inbound"
				break
			;;
			3)
				echo "[i] Outbound Traffic Selected"
				filtertraffic="outbound"
				break
			;;
			e|exit)
				echo "[*] Exiting!"
				echo; exit 0
			;;
			*)
				Invalid_Option "$mode1"
			;;
		esac
	done
	echo
	echo
	while true; do
		Show_Menu "Enable Logging (Used For Generating Stats And Monitoring Blocked IP's)" \
			"Yes - (Recommended)" \
			"No" \
			"Exit"
		Prompt_Input "1-2" mode3
		case "${mode3:?}" in
			1)
				echo "[i] Logging Enabled"
				logmode="enabled"
				iotlogging="enabled"
				break
			;;
			2)
				echo "[i] Logging Disabled"
				logmode="disabled"
				iotlogging="disabled"
				break
			;;
			e|exit|back|menu)
				echo "[*] Exiting!"
				echo; exit 0
			;;
			*)
				Invalid_Option "$mode3"
			;;
		esac
	done
	echo
	echo
	while true; do
		Show_Menu "Enable Malware Blacklist Auto-Updates?" \
			"Yes (Daily) - (Recommended)" \
			"Yes (Weekly)" \
			"No" \
			"Exit"
		Prompt_Input "1-3" mode4
		case "${mode4:?}" in
			1)
				echo "[i] Malware Blacklist Updating Enabled & Scheduled Every Day"
				banmalwareupdate="daily"
				forcebanmalwareupdate="enabled"
				break
			;;
			2)
				echo "[i] Malware Blacklist Auto-Updates Enabled & Scheduled For Every Monday"
				banmalwareupdate="weekly"
				forcebanmalwareupdate="enabled"
				break
			;;
			3)
				echo "[i] Malware Blacklist Auto-Updates Disabled"
				banmalwareupdate="disabled"
				break
			;;
			e|exit|back|menu)
				echo "[*] Exiting!"
				echo
				exit 0
			;;
			*)
				Invalid_Option "$mode4"
			;;
		esac
	done
	echo
	echo
	while true; do
		Show_Menu "Enable Weekly Skynet Auto-Update?" \
			"Yes - (Recommended)" \
			"No" \
			"Exit"
		Prompt_Input "1-2" mode5
		case "${mode5:?}" in
			1)
				echo "[i] Skynet Auto-Updates Enabled & Scheduled For 1.25am Every Monday"
				autoupdate="enabled"
				break
			;;
			2)
				echo "[i] Skynet Auto-Updates Disabled"
				autoupdate="disabled"
				break
			;;
			e|exit|back|menu)
				echo "[*] Exiting!"
				echo
				exit 0
			;;
			*)
				Invalid_Option "$mode5"
			;;
		esac
	done
	echo
	Maintain_Script_Hooks firewall-start services-stop service-event post-mount unmount || { echo "[*] Failed To Maintain Script Hooks"; echo; exit 1; }
	if Swap_Required && ! Check_Swap; then Create_Swap || return 1; fi
	Copy_Install_Data "${device}/skynet" || return 1
	skynetloc="${device}/skynet"
	skynetcfg="${skynetloc}/skynet.cfg"
	skynetlog="${skynetloc}/skynet.log"
	skynetevents="${skynetloc}/events.log"
	skynetipset="${skynetloc}/skynet.ipset"
	skynetrules="${skynetloc}/skynet.rules"
	rulestatusmanifest="${skynetloc}/lists/rules/.manifest"
	rulesdatadir="${skynetloc}/lists/rules/data"
	RULE_REASON_INDEX="${skynetloc}/lists/rules/.reasons"
	touch "$skynetevents" && chmod 600 "$skynetevents" || return 1
	remotedir="https://raw.githubusercontent.com/Adamm00/IPSet_ASUS/master"
	mkdir -p "${skynetloc}/webui" || return 1
	Download_File "webui/skynet.asp" "${skynetloc}/webui/skynet.asp" \
		|| { echo "[*] Failed To Install WebUI"; echo; exit 1; }
	[ -z "$(nvram get odmpid)" ] && model="$(nvram get productid)" || model="$(nvram get odmpid)"
	if [ -z "$loginvalid" ]; then loginvalid="disabled"; fi
	if [ -z "$logfirewall" ]; then logfirewall="disabled"; fi
	if [ -z "$logsize" ]; then logsize="10"; fi
	if [ -z "$unbanprivateip" ]; then unbanprivateip="enabled"; fi
	if [ -z "$banaiprotect" ]; then banaiprotect="enabled"; fi
	if [ -z "$securemode" ]; then securemode="enabled"; fi
	if [ -z "$extendedstats" ]; then extendedstats="enabled"; fi
	if [ -z "$syslogloc" ]; then syslogloc="/tmp/syslog.log"; fi
	if [ -z "$syslog1loc" ]; then syslog1loc="/tmp/syslog.log-1"; fi
	if [ -z "$iotblocked" ]; then iotblocked="disabled"; fi
	if [ -z "$iotlogging" ]; then iotlogging="enabled"; fi
	if [ -z "$iotproto" ]; then iotproto="udp"; fi
	if [ -z "$lookupcountry" ]; then lookupcountry="enabled"; fi
	if [ -z "$cdnwhitelist" ]; then cdnwhitelist="enabled"; fi
	if [ -z "$displaywebui" ]; then displaywebui="enabled"; fi
	if ! V8_Upgrade_Pending; then Initialize_Rule_Registry || return 1; fi
	Write_Config || { echo "[*] Failed To Save Configuration"; echo; exit 1; }
	cmdline="sh /jffs/scripts/firewall start skynetloc=${device}/skynet # Skynet"
	Publish_Skynet_Hook /jffs/scripts/firewall-start "$cmdline" || { echo "[*] Failed To Update Firewall-Start Hook"; echo; exit 1; }
	unset "cmdline"
	echo
	nvram commit
	if [ "$forcereboot" = "1" ]; then
		Prompt_Typed "installconfirm" "i" "[i] Reboot Required To Complete Installation"
		unset "installconfirm"
		service reboot
		exit 0
	fi
	Unload_Cron "all"
	Unload_Skynet_Firewall_Rules || { echo "[*] Failed To Unload Skynet Firewall Rules"; echo; exit 1; }
	Unload_IPSets
	echo "[i] Restarting Firewall Service To Complete Installation"
	installwaiting="1"
	restartfirewall="1"
	nolog="2"
}

Dispatch_Uninstall() {
	Check_Lock "$@" || return 1
	echo "If You Were Experiencing Issues, Try Update Or Visit SNBForums/GitHub For Support"
	echo "https://github.com/Adamm00/IPSet_ASUS"
	echo
	while true; do
		Show_Menu "Warning - This Will Delete All Files In The Skynet Directory. Are You Sure You Want To Uninstall?" \
			"Yes" \
			"No" \
			"Exit"
		uninstallconfirm=""
		Prompt_Input "1-2" uninstallconfirm
		case "$uninstallconfirm" in
			1)
				if Swap_File_Is_Manageable; then
					while true; do
						Show_Menu "Would You Like To Remove The SWAP File?" \
							"Yes" \
							"No" \
							"Exit"
						Prompt_Input "1-2" removeswap
						case "${removeswap:?}" in
							1)
								Remove_Swap || return 1
								break
							;;
							2)
								break
							;;
							e|exit)
								echo "[*] Exiting!"
								echo; exit 0
							;;
							*)
								Invalid_Option "$removeswap"
							;;
						esac
					done
				fi
				echo "[i] Unloading Skynet Components"
				# Stop producers first; syslog cleanup below does not require history,
				# a synchronized clock or live sets from a previously disabled install.
				rm -f "$STARTUP_READY" "$STARTUP_PENDING" || { echo "[*] Failed To Clear Startup State"; return 1; }
				Unload_Cron "all" || { echo "[*] Failed To Remove Skynet Schedules"; return 1; }
				Unload_Skynet_Firewall_Rules || { echo "[*] Failed To Unload Skynet Firewall Rules"; echo; exit 1; }
				Unload_IPSets || { echo "[*] Failed To Unload Skynet IPSets"; return 1; }
				Uninstall_WebUI_Page || { echo "[*] Failed To Remove Skynet WebUI"; return 1; }
				if ! nvram set fw_log_x=none || ! nvram commit; then echo "[*] Failed To Restore Firewall Logging Setting"; return 1; fi
				echo "[i] Removing Skynet Entries From Syslog"
				Purge_Uninstall_Syslog || { echo "[*] Failed To Clean Syslog - Uninstaller Retained"; return 1; }
				for uninstallhook in /jffs/scripts/firewall-start /jffs/scripts/services-stop /jffs/scripts/service-event /jffs/configs/profile.add /jffs/configs/dnsmasq.conf.add; do
					[ -e "$uninstallhook" ] || continue
					sed -i '\~# Skynet~d' "$uninstallhook" || { echo "[*] Failed To Remove Skynet Hook ($uninstallhook)"; return 1; }
				done
				Restart_Domain_Dnsmasq || { echo "[*] Failed To Restart DNS Service"; return 1; }
				[ ! -f "/opt/etc/syslog-ng.d/skynet" ] || echo "[i] Reconfigure Scribe To Restore Its Standard Firewall Log Handler"
				echo "[i] Restarting Firewall Service"
				Request_Service_Restart restart_firewall || { echo "[*] Failed To Restart Firewall Service"; return 1; }
				echo "[i] Deleting Skynet Files"
				# Retain the executable until data removal succeeds so a failed
				# cleanup can be retried. Never unlink the active state-lock inode.
				rm -rf "/jffs/addons/shared-whitelists/shared-Skynet-whitelist" "/jffs/addons/shared-whitelists/shared-Skynet2-whitelist" "${skynetloc}" "/tmp/skynet.lock" \
					|| { echo "[*] Failed To Delete Skynet Data - Uninstaller Retained"; return 1; }
				rm -f /tmp/skynet/*.pending /tmp/skynet/maintenance.status /tmp/skynet/syslog-clean.* \
					|| { echo "[*] Failed To Clear Skynet Runtime State"; return 1; }
				rm -f "/opt/bin/firewall" "/jffs/scripts/firewall" || { echo "[*] Failed To Delete Skynet Executable"; return 1; }
				exit 0
			;;
			2|e|exit)
				echo "[*] Exiting!"
				echo; exit 0
			;;
			*)
				Invalid_Option "$uninstallconfirm"
			;;
		esac
	done
}

Dispatch_Unknown() {
	Command_Not_Recognized
}

Dispatch_Command() {
	case "$1" in
		unban) Dispatch_Unban "$@" ;;
		ban) Dispatch_Ban "$@" ;;
		banmalware) Dispatch_BanMalware "$@" ;;
		rules) Dispatch_Rules "$@" ;;
		whitelist) Dispatch_Whitelist "$@" ;;
		import) Dispatch_Import "$@" ;;
		save) Dispatch_Save "$@" ;;
		persist) Dispatch_Persist "$@" ;;
		maintenance) Dispatch_Maintenance "$@" ;;
		collect) Dispatch_Collect "$@" ;;
		start) Dispatch_Start "$@" ;;
		restart) Dispatch_Restart "$@" ;;
		disable) Dispatch_Disable "$@" ;;
		update|amtmupdate) Dispatch_Update "$@" ;;
		settings) Dispatch_Settings "$@" ;;
		webui) Dispatch_WebUI "$@" ;;
		debug) Dispatch_Debug "$@" ;;
		stats) Dispatch_Stats "$@" ;;
		install) Dispatch_Install "$@" ;;
		uninstall) Dispatch_Uninstall "$@" ;;
		*) Dispatch_Unknown "$@" ;;
	esac
}
#######################
#- Interactive Menus -#
#######################

Menu_Validate_Entry_List() {
	menuentrytype="$1"
	menuentrylist="$(Normalize_List "$2")" || return 1
	for menuentry in $menuentrylist; do
		Validate_IPSet_Entry_Type "$menuentrytype" "$menuentry" || return 1
	done
}

Menu_Validate_Homogeneous_IPSet_List() {
	menuentrylist="$(Normalize_List "$1")" || return 1
	menuentrytype=""
	for menuentry in $menuentrylist; do
		if printf '%s\n' "$menuentry" | Is_IP; then menucurrenttype="ip"
		elif printf '%s\n' "$menuentry" | Is_Range; then menucurrenttype="range"
		else return 1
		fi
		[ -z "$menuentrytype" ] && menuentrytype="$menucurrenttype"
		[ "$menuentrytype" = "$menucurrenttype" ] || return 1
	done
}

Menu_Validate_Domain_List() {
	menudomainraw="$(Normalize_List "$1")" || return 1
	menudomainlist=""
	for menudomain in $menudomainraw; do
		menudomain="$(Normalize_Domain "$menudomain")" || return 1
		menudomainlist="${menudomainlist}${menudomainlist:+ }$menudomain"
	done
}

Menu_Validate_ASN_List() {
	menuasnraw="$(Normalize_List "$1")" || return 1
	menuasnlist=""
	for menuasn in $menuasnraw; do
		menuasn="$(Normalize_ASN_Arguments "$menuasn")" || return 1
		menuasnlist="${menuasnlist}${menuasnlist:+ }$menuasn"
	done
}

Menu_Unban() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="unban"
		while true; do
			Show_Menu "Select Unban Type:" \
				"IP" \
				"Range" \
				"Domain" \
				"Comment" \
				"Country" \
				"ASN" \
				"Malware Lists" \
				"Non Manual Bans" \
				"All" \
				"Exit"
			Prompt_Input "1-9" menu2
			case "$menu2" in
				1)
					option2="ip"
					Prompt_Typed "option3" "IPs" "Input IPs To Unban Separated By Spaces:"
					if ! Menu_Validate_Entry_List ip "$option3"; then echo "[*] One Or More Entries Are Not Valid IPs"; echo; unset "option2" "option3"; continue; fi
					option3="$menuentrylist"; option3list="1"
					break
				;;
				2)
					option2="range"
					Prompt_Typed "option3" "Ranges" "Input Ranges To Unban Separated By Spaces:"
					if ! Menu_Validate_Entry_List range "$option3"; then echo "[*] One Or More Entries Are Not Valid Ranges"; echo; unset "option2" "option3"; continue; fi
					option3="$menuentrylist"; option3list="1"
					break
				;;
				3)
					option2="domain"
					Prompt_Typed "option3" "Domains" "Input Domains To Unban Separated By Spaces:"
					if ! Menu_Validate_Domain_List "$option3"; then echo "[*] One Or More Domains Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menudomainlist"; option3list="1"
					break
				;;
				4)
					option2="comment"
					Prompt_Typed "option3" "Comment" "Remove Bans Matching Comment:"
					if [ "${#option3}" -gt "255" ]; then echo "[*] $option3 Is Not A Valid Comment. 255 Chars Max"; echo; unset "option2" "option3"; continue; fi
					if [ -z "${option3}" ]; then echo "[*] Comment Field Can't Be Empty - Please Try Again"; echo; unset "option2" "option3"; continue; fi
					break
				;;
				5)
					option2="country"
					break
				;;
				6)
					option2="asn"
					Prompt_Typed "option3" "ASNs" "Input ASNs To Unban Separated By Spaces:"
					if ! Menu_Validate_ASN_List "$option3"; then echo "[*] One Or More ASNs Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menuasnlist"; option3list="1"
					break
				;;
				7)
					option2="malware"
					break
				;;
				8)
					option2="nomanual"
					break
				;;
				9)
					option2="all"
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_Ban() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="ban"
		while true; do
			Show_Menu "Select Ban Type:" \
				"IP" \
				"Range" \
				"Domain" \
				"Country" \
				"ASN" \
				"Exit"
			Prompt_Input "1-5" menu2
			case "$menu2" in
				1)
					option2="ip"
					Prompt_Typed "option3" "IPs" "Input IPs To Ban Separated By Spaces:"
					if ! Menu_Validate_Entry_List ip "$option3"; then echo "[*] One Or More Entries Are Not Valid IPs"; echo; unset "option2" "option3"; continue; fi
					option3="$menuentrylist"; option3list="1"
					Prompt_Typed "option5" "Comment" "Input Comment For Ban:"
					if ! Validate_IPSet_Comment "$option5" 242; then echo "[*] Comment Contains Invalid Characters Or Exceeds 242 Bytes"; echo; unset "option2" "option3" "option5"; continue; fi
					[ -z "$option5" ] || option4="comment"
					break
				;;
				2)
					option2="range"
					Prompt_Typed "option3" "Ranges" "Input Ranges To Ban Separated By Spaces:"
					if ! Menu_Validate_Entry_List range "$option3"; then echo "[*] One Or More Entries Are Not Valid Ranges"; echo; unset "option2" "option3"; continue; fi
					option3="$menuentrylist"; option3list="1"
					Prompt_Typed "option5" "Comment" "Input Comment For Ban:"
					if ! Validate_IPSet_Comment "$option5" 242; then echo "[*] Comment Contains Invalid Characters Or Exceeds 242 Bytes"; echo; unset "option2" "option3" "option5"; continue; fi
					[ -z "$option5" ] || option4="comment"
					break
				;;
				3)
					option2="domain"
					Prompt_Typed "option3" "Domains" "Input Domains To Ban Separated By Spaces:"
					if ! Menu_Validate_Domain_List "$option3"; then echo "[*] One Or More Domains Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menudomainlist"; option3list="1"
					break
				;;
				4)
					option2="country"
					if [ -n "$countrylist" ]; then echo "Countries Currently Banned: (${countrylist})"; fi
					Prompt_Typed "option3" "Countries" "Input Country Abbreviations To Ban:"
					if [ -z "$option3" ]; then echo "[*] Country Field Can't Be Empty - Please Try Again"; echo; unset "option2" "option3"; continue; fi
					if printf '%s\n' "$option3" | grep -qF "\""; then echo "[*] Country Field Can't Include Quotes - Please Try Again"; echo; unset "option2" "option3"; continue; fi
					option3list="1"
					break
				;;
				5)
					option2="asn"
					Prompt_Typed "option3" "ASNs" "Input ASNs To Ban Separated By Spaces:"
					if ! Menu_Validate_ASN_List "$option3"; then echo "[*] One Or More ASNs Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menuasnlist"; option3list="1"
					Prompt_Typed "option5" "Lifetime" "Lifetime: 15m, 1h, 6h, 24h, 7d (Enter For Permanent):"
					case "$option5" in
						"") unset "option4" ;;
						15m|1h|6h|24h|7d) option4="timeout" ;;
						*) echo "[*] Invalid Lifetime"; echo; unset "option2" "option3" "option4" "option5"; continue ;;
					esac
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_BanMalware() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="banmalware"
		while true; do
			Show_Menu "Malware Blacklist & Threat Feeds:" \
				"Update Malware Blacklist" \
				"View Threat Feed Status" \
				"View Threat Feed Sources" \
				"Change Filter List URL" \
				"Reset Filter List URL" \
				"Exclude Threat Feeds" \
				"Include Threat Feeds" \
				"Enable All Threat Feeds" \
				"Exit"
			Prompt_Input "1-8" menu2
			case "$menu2" in
				1)
					break
				;;
				2)
					option2="status"
					break
				;;
				3)
					option2="sources"
					break
				;;
				4)
					Prompt_Typed "option2" "URL" "Input Custom Filter List URL:"
					if [ -z "$option2" ]; then echo "[*] URL Field Can't Be Empty - Please Try Again"; echo; unset "option2"; continue; fi
					break
				;;
				5)
					option2="reset"
					break
				;;
				6)
					option2="exclude"
					Prompt_Typed "option3" "Feeds" "Input Threat Feed Names Separated By Spaces:"
					if [ -z "$option3" ]; then echo "[*] Exclusion List Can't Be Empty - Please Try Again"; echo; unset "option2" "option3"; continue; fi
					break
				;;
				7)
					option2="include"
					Prompt_Typed "option3" "Feeds" "Input Excluded Threat Feed Names Separated By Spaces:"
					if [ -z "$option3" ]; then echo "[*] Include List Can't Be Empty - Please Try Again"; echo; unset "option2" "option3"; continue; fi
					break
				;;
				8)
					option2="exclude"
					option3="reset"
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_Rules() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="rules"
		Show_Menu "Dynamic Rule Management:" \
			"View Rule Status" \
			"Refresh Domain And ASN Rules" \
			"Exit"
		Prompt_Input "1-2" menu2
		case "$menu2" in
			1) option2="status"; break ;;
			2) option2="refresh"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu2" ;;
		esac
	done
}

Menu_Whitelist() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="whitelist"
		while true; do
			Show_Menu "Select Whitelist Option:" \
				"IP/Range" \
				"Domain" \
				"ASN" \
				"Refresh VPN Whitelist" \
				"Remove Entries" \
				"Refresh Entries" \
				"View Entries" \
				"Exit"
			Prompt_Input "1-7" menu2
			case "$menu2" in
				1)
					Prompt_Typed "option3" "IPs/Ranges" "Input IPs Or Ranges To Whitelist Separated By Spaces:"
					if ! Menu_Validate_Homogeneous_IPSet_List "$option3"; then echo "[*] Entries Must Be Valid And All Use The Same IP Or Range Type"; echo; unset "option2" "option3"; continue; fi
					option2="$menuentrytype"; option3="$menuentrylist"; option3list="1"
					Prompt_Typed "option5" "Comment" "Input Comment For Whitelist:"
					if ! Validate_IPSet_Comment "$option5" 242; then echo "[*] Comment Contains Invalid Characters Or Exceeds 242 Bytes"; echo; unset "option2" "option3" "option5"; continue; fi
					[ -z "$option5" ] || option4="comment"
					break
				;;
				2)
					option2="domain"
					Prompt_Typed "option3" "Domains" "Input Domains To Whitelist Separated By Spaces:"
					if ! Menu_Validate_Domain_List "$option3"; then echo "[*] One Or More Domains Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menudomainlist"; option3list="1"
					break
				;;
				3)
					option2="asn"
					Prompt_Typed "option3" "ASNs" "Input ASNs To Whitelist Separated By Spaces:"
					if ! Menu_Validate_ASN_List "$option3"; then echo "[*] One Or More ASNs Are Not Valid"; echo; unset "option2" "option3"; continue; fi
					option3="$menuasnlist"; option3list="1"
					break
				;;
				4)
					option2="vpn"
					break
				;;
				5)
					option2="remove"
					while true; do
						Show_Menu "Remove From Whitelist:" \
							"All Non-Default Entries" \
							"IP/Range" \
							"Domain" \
							"ASN" \
							"Entries Matching Comment" \
							"Exit"
						Prompt_Input "1-5" menu3
						case "${menu3:?}" in
							1)
								option3="all"
								break
							;;
							2)
								option3="entry"
								Prompt_Typed "option4" "IP/Range" "Input IP Or Range To Remove:"
								if ! printf '%s\n' "$option4" | Is_IPRange; then echo "[*] $option4 Is Not A Valid IP/Range"; echo; unset "option3" "option4"; continue; fi
								break
							;;
							3)
								option3="domain"
								Prompt_Typed "option4" "Domains" "Input Domains To Remove Separated By Spaces:"
								if ! Menu_Validate_Domain_List "$option4"; then echo "[*] One Or More Domains Are Not Valid"; echo; unset "option3" "option4"; continue; fi
								option4="$menudomainlist"; option4list="1"
								break
							;;
							4)
								option3="asn"
								Prompt_Typed "option4" "ASNs" "Input ASNs To Remove Separated By Spaces:"
								if ! Menu_Validate_ASN_List "$option4"; then echo "[*] One Or More ASNs Are Not Valid"; echo; unset "option3" "option4"; continue; fi
								option4="$menuasnlist"; option4list="1"
								break
							;;
							5)
								option3="comment"
								Prompt_Typed "option4" "Comment" "Remove Entries Based On Comment:"
								if [ "${#option4}" -gt "255" ]; then echo "[*] $option4 Is Not A Valid Comment. 255 Chars Max"; echo; unset "option3" "option4"; continue; fi
								if [ -z "${option4}" ]; then echo "[*] Comment Field Can't Be Empty - Please Try Again"; echo; unset "option3" "option4"; continue; fi
								break
							;;
							e|exit|back|menu)
								Return_To_Menu
								break
							;;
							*)
								Invalid_Option "$menu3"
							;;
						esac
					done
					break
				;;
				6)
					option2="refresh"
					break
				;;
				7)
					option2="view"
					while true; do
						Show_Menu "Select Entries To View:" \
							"All" \
							"Manually Added IPs" \
							"Manually Added Domains" \
							"Imported Entries" \
							"Exit"
						Prompt_Input "1-4" menu3
						case "$menu3" in
							1)
								break
							;;
							2)
								option3="ips"
								break
							;;
							3)
								option3="domains"
								break
							;;
							4)
								option3="imported"
								break
							;;
							e|exit|back|menu)
								Return_To_Menu
								break
							;;
							*)
								Invalid_Option "$menu3"
							;;
						esac
					done
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_Import() {
	while :; do
		if ! Menu_Require_Running; then break; fi
		option1="import"
		echo "[i] Imports Are One-Time Copies And Are Not Refreshed Automatically"
		echo "[i] Entries May Include Inline Comments: 1.1.1.1 # My Comment"
		echo "[i] Use Malware Blacklist Sources For Scheduled Blacklist Updates"
		while true; do
			Show_Menu "Select Where To Import List:" \
				"Blacklist" \
				"Whitelist" \
				"Exit"
			Prompt_Input "1-2" menu3
			case "$menu3" in
				1)
					option2="blacklist"
					break
				;;
				2)
					option2="whitelist"
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu3"
				;;
			esac
		done
		Prompt_Typed "option3" "File" "Input URL/Local File To Import:"
		if [ -z "$option3" ]; then echo "[*] File Field Can't Be Empty - Please Try Again"; echo; unset "option1" "option2" "option3"; continue; fi
		break
	done
}

Menu_Update() {
	while :; do
		option1="update"
		while true; do
		Show_Menu "Select Update Option:" \
			"Check For And Install Any New Updates" \
			"Check For Updates Only" \
			"Force Update Even If No Updates Detected" \
			"Exit"
		Prompt_Input "1-3" menu2
		case "$menu2" in
				1)
					break
				;;
				2)
					option2="check"
					break
				;;
				3)
					option2="-f"
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_Settings_Toggle() {
	Require_Running
	option2="$1"
	while true; do
		Show_Menu "$2" \
			"Enable" \
			"Disable" \
			"Exit"
		Prompt_Input "1-2" menu3
		case "$menu3" in
			1) option3="enable"; break ;;
			2) option3="disable"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Settings_Malware_Schedule() {
	Require_Running
	option2="banmalware"
	while true; do
		Show_Menu "Select Malware Blacklist Updating Frequency:" \
			"Daily" \
			"Weekly" \
			"Disable" \
			"Exit"
		Prompt_Input "1-3" menu3
		case "$menu3" in
			1) option3="daily"; break ;;
			2) option3="weekly"; break ;;
			3) option3="disable"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Settings_Log_Size() {
	Require_Running
	option2="logsize"
	while true; do
		Show_Menu "Select Log Size:" \
			"10MB (Default)" \
			"Custom" \
			"Exit"
		Prompt_Input "1-2" menu3
		case "$menu3" in
			1) option3="10"; break ;;
			2)
				Prompt_Typed "option3" "Size" "Input Custom Log Size (10-200MB):"
				option3="$(Normalize_Log_Size "$option3")" || { echo; echo "[*] Log Size Must Be Between 10 And 200MB"; echo; unset "option3"; continue; }
				break
			;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Settings_Traffic_Filter() {
	Require_Running
	option2="filter"
	while true; do
		Show_Menu "Select Traffic Filtering Mode:" \
			"Inbound & Outbound (Recommended)" \
			"Inbound" \
			"Outbound" \
			"Exit"
		Prompt_Input "1-3" menu3
		case "$menu3" in
			1) option3="all"; break ;;
			2) option3="inbound"; break ;;
			3) option3="outbound"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Settings_Syslog() {
	Require_Running
	while true; do
		Show_Menu "Select Syslog To Configure:" \
			"syslog.log" \
			"syslog.log-1" \
			"Exit"
		Prompt_Input "1-2" menu3
		case "$menu3" in
			1) option2="syslog"; sysloglabel="Syslog" ;;
			2) option2="syslog1"; sysloglabel="Syslog-1" ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3"; continue ;;
		esac
		while true; do
			Show_Menu "Select Syslog Location:" \
				"Automatic (Both Log Paths)" \
				"Custom" \
				"Exit"
			Prompt_Input "1-2" menu3
			case "$menu3" in
				1) option3="auto"; break ;;
				2)
					Prompt_Typed "option3" "File" "Input Custom $sysloglabel Location:"
					if [ -z "$option3" ]; then echo "[*] File Field Can't Be Empty - Please Try Again"; echo; unset "option3"; continue; fi
					break
				;;
				e|exit|back|menu) Return_To_Menu; break ;;
				*) Invalid_Option "$menu3" ;;
			esac
		done
		break
	done
	unset "sysloglabel"
}

Menu_Settings_IOT() {
	Require_Running
	option2="iot"
	while true; do
		Show_Menu "Select IoT Option:" \
			"Enable IoT WAN Blocking" \
			"Disable IoT WAN Blocking" \
			"Unban Devices" \
			"Ban Devices" \
			"View IoT Device List" \
			"Set Custom Allowed Ports" \
			"Allow NTP Time Sync Only (Default)" \
			"Block All WAN Ports" \
			"Select Allowed Protocols" \
			"Exit"
		Prompt_Input "1-9" menu3
		case "$menu3" in
			1) option3="enable"; break ;;
			2) option3="disable"; break ;;
			3) option3="unban"; Prompt_Typed "option4" "IP" "Input Local IPs/Ranges Separated By Spaces:"; break ;;
			4) option3="ban"; Prompt_Typed "option4" "IP" "Input Local IPs/Ranges Separated By Spaces:"; break ;;
			5) option3="view"; break ;;
			6)
				option3="ports"
				case "$iotports" in
					""|none) ;;
					*) echo "Current Custom Ports Allowed: $(Grn "$iotports")"; echo ;;
				esac
				Prompt_Typed "option4" "Ports" "Input Custom Ports Separated By Spaces:"
				break
			;;
			7) option3="ports"; option4="default"; break ;;
			8) option3="ports"; option4="none"; break ;;
			9)
				option3="proto"
				while true; do
					Show_Menu "Select Port Protocol To Allow:" \
						"UDP" \
						"TCP" \
						"Both" \
						"Exit"
					menu4=""
					Prompt_Input "1-3" menu4
					case "$menu4" in
						1) option4="udp"; break ;;
						2) option4="tcp"; break ;;
						3) option4="all"; break ;;
						e|exit|back|menu) Return_To_Menu; break ;;
						*) Invalid_Option "$menu4" ;;
					esac
				done
				break
			;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Settings() {
	while :; do
		option1="settings"
		while true; do
			Show_Menu "Select Settings Category:" \
				"Updates & Lists" \
				"Protection" \
				"IoT WAN Blocking" \
				"Logging & Statistics" \
				"Integration & Advanced" \
				"Exit"
			settingscategory=""
			Prompt_Input "1-5" settingscategory
			settingsitem=""
			case "$settingscategory" in
				1)
					Show_Menu "Updates & Lists:" "Skynet Auto-Updates" "Malware List Auto-Updates" "Exit"
					Prompt_Input "1-2" settingsitem
					case "$settingsitem" in 1) menu2="1" ;; 2) menu2="2" ;; e|exit|back|menu) continue ;; *) Invalid_Option "$settingsitem"; continue ;; esac
				;;
				2)
					Show_Menu "Protection:" "Traffic Filtering" "Unban Private IPs" "Import AiProtection Bans" "Secure Mode" "CDN Whitelisting" "Exit"
					Prompt_Input "1-5" settingsitem
					case "$settingsitem" in 1) menu2="6" ;; 2) menu2="7" ;; 3) menu2="8" ;; 4) menu2="9" ;; 5) menu2="16" ;; e|exit|back|menu) continue ;; *) Invalid_Option "$settingsitem"; continue ;; esac
				;;
				3)
					Show_Menu "IoT WAN Blocking:" "Devices & WAN Access" "IoT Block Logging" "Exit"
					Prompt_Input "1-2" settingsitem
					case "$settingsitem" in 1) menu2="13" ;; 2) menu2="14" ;; e|exit|back|menu) continue ;; *) Invalid_Option "$settingsitem"; continue ;; esac
				;;
				4)
					Show_Menu "Logging & Statistics:" "Packet Logging" "Invalid Packet Logging" "Log Size" "Extended Statistics" "Log Source & Paths" "Country Lookup" "Firewall Drop Logging" "Exit"
					Prompt_Input "1-7" settingsitem
					case "$settingsitem" in 1) menu2="3" ;; 2) menu2="4" ;; 3) menu2="5" ;; 4) menu2="10" ;; 5) menu2="12" ;; 6) menu2="15" ;; 7) menu2="18" ;; e|exit|back|menu) continue ;; *) Invalid_Option "$settingsitem"; continue ;; esac
				;;
				5) menu2="17" ;;
				e|exit|back|menu) Return_To_Menu; break ;;
				*) Invalid_Option "$settingscategory"; continue ;;
			esac
			case "$menu2" in
				1) Menu_Settings_Toggle "autoupdate" "Select Skynet Auto-Update Option:" ;;
				2) Menu_Settings_Malware_Schedule ;;
				3) Menu_Settings_Toggle "logmode" "Select Packet Logging Option:" ;;
				4) Menu_Settings_Toggle "loginvalid" "Select Invalid Packet Logging Option:" ;;
				5) Menu_Settings_Log_Size ;;
				6) Menu_Settings_Traffic_Filter ;;
				7) Menu_Settings_Toggle "unbanprivate" "Select Unban Private IPs Option:" ;;
				8) Menu_Settings_Toggle "banaiprotect" "Select AiProtection Ban Import Option:" ;;
				9) Menu_Settings_Toggle "securemode" "Select Secure Mode Option:" ;;
				10) Menu_Settings_Toggle "extendedstats" "Select Extended Statistics Option:" ;;
				12) Menu_Settings_Syslog ;;
				13) Menu_Settings_IOT ;;
				14) Menu_Settings_Toggle "iotlogging" "Select IoT Block Logging Option:" ;;
				15) Menu_Settings_Toggle "lookupcountry" "Select Country Lookup Option:" ;;
				16) Menu_Settings_Toggle "cdnwhitelist" "Select CDN Whitelisting Option:" ;;
				17) Menu_Settings_Toggle "webui" "Select WebUI Option:" ;;
				18) Menu_Settings_Toggle "logfirewall" "Select Firewall Drop Logging Option:" ;;
				e|exit|back|menu) Return_To_Menu ;;
				*) Invalid_Option "$menu2"; continue ;;
			esac
			break
		done
		break
	done
}

Menu_Debug() {
	while :; do
		option1="debug"
		while true; do
			Show_Menu "Select Debug Option:" \
				"Watch Blocked Traffic" \
				"System Diagnostics" \
				"Clean Syslog" \
				"Swap File Management" \
				"Create Backup" \
				"Restore Latest Backup" \
				"Exit"
			Prompt_Input "1-6" menu2
			case "$menu2" in
				1)
					Require_Running
					option2="watch"
					while true; do
						Show_Menu "Select Watch Option:" \
							"All" \
							"IP" \
							"Port" \
							"Exit"
						Prompt_Input "1-3" menu3
						case "$menu3" in
							1)
								break
							;;
							2)
								option3="ip"
								Prompt_Typed "option4" "IP"
								if ! printf '%s\n' "$option4" | Is_IP; then echo "[*] $option4 Is Not A Valid IP"; echo; unset "option3" "option4"; continue; fi
								break
							;;
							3)
								option3="port"
								Prompt_Typed "option4" "Port"
								if ! printf '%s\n' "$option4" | Is_Port; then echo "[*] $option4 Is Not A Valid Port"; echo; unset "option3" "option4"; continue; fi
								break
							;;
							e|exit|back|menu)
								Return_To_Menu
								break
							;;
							*)
								Invalid_Option "$menu3"
							;;
						esac
					done
					break
				;;
				2)
					option2="info"
					break
				;;
				3)
					option2="clean"
					break
				;;
				4)
					option2="swap"
					while true; do
						Show_Menu "Select Swap Option:" \
							"Install" \
							"Uninstall" \
							"Exit"
						Prompt_Input "1-2" menu3
						case "$menu3" in
							1)
								option3="install"
								break
							;;
							2)
								option3="uninstall"
								break
							;;
							e|exit|back|menu)
								Return_To_Menu
								break
							;;
							*)
								Invalid_Option "$menu3"
							;;
						esac
					done
					break
				;;
				5)
					Require_Running
					option2="backup"
					break
				;;
				6)
					Require_Running
					option2="restore"
					break
				;;
				e|exit|back|menu)
					Return_To_Menu
					break
				;;
				*)
					Invalid_Option "$menu2"
				;;
			esac
		done
		break
	done
}

Menu_Stats_Result_Count() {
	menucount=""
	while true; do
		Show_Menu "Select Result Count:" \
			"10" \
			"20" \
			"50" \
			"Custom" \
			"Exit"
		Prompt_Input "1-4" menu3
		case "$menu3" in
			1) menucount="10"; break ;;
			2) menucount="20"; break ;;
			3) menucount="50"; break ;;
			4)
				Prompt_Typed "menucount" "Number" "Enter Custom Amount:"
				if ! Is_Numeric "$menucount"; then echo "[*] $menucount Isn't A Valid Number!"; echo; unset "menucount"; continue; fi
				break
			;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Stats_Display() {
	Menu_Stats_Result_Count
	option3="$menucount"
	unset "menucount"
	while true; do
		Show_Menu "Select Protocol:" \
			"All" \
			"TCP" \
			"UDP" \
			"ICMP" \
			"Exit"
		Prompt_Input "1-4" menu4
		case "$menu4" in
			1) break ;;
			2) option2="tcp"; break ;;
			3) option2="udp"; break ;;
			4) option2="icmp"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu4" ;;
		esac
	done
}

Menu_Stats_Connections() {
	option3="connections"
	while true; do
		Show_Menu "Select Connection Filter:" \
			"All Results" \
			"Search By IP" \
			"Search By Port" \
			"Search By Protocol" \
			"Search By Identification" \
			"Exit"
		menu5=""
		Prompt_Input "1-5" menu5
		case "$menu5" in
			1) break ;;
			2)
				option4="ip"
				Prompt_Typed "option5" "IP"
				if ! printf '%s\n' "$option5" | Is_IP; then echo "[*] $option5 Is Not A Valid IP"; echo; unset "option4" "option5"; continue; fi
				break
			;;
			3)
				option4="port"
				Prompt_Typed "option5" "Port"
				if ! printf '%s\n' "$option5" | Is_Port; then echo "[*] $option5 Is Not A Valid Port"; echo; unset "option4" "option5"; continue; fi
				break
			;;
			4)
				option4="proto"
				Prompt_Typed "option5" "Protocol"
				case "$option5" in tcp|udp|icmp) break ;; *) echo "[*] $option5 Is Not A Valid Protocol"; echo; unset "option4" "option5" ;; esac
			;;
			5) option4="id"; Prompt_Typed "option5" "Identification"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu5" ;;
		esac
	done
}

Menu_Stats_Search() {
	option2="search"
	while true; do
		Show_Menu "Select Statistics Search:" \
			"Entries For A Specific Port" \
			"Entries For A Specific IP" \
			"Entries For A Specific Domain" \
			"Search Malware Lists For IP" \
			"Search Ban Reasons" \
			"Search Manual Bans" \
			"Recent Activity" \
			"Outbound Entries From A Local Device" \
			"Hourly Reports" \
			"Invalid Packets" \
			"Active Connections" \
			"IoT Packets" \
			"Firewall Drops" \
			"Exit"
		Prompt_Input "1-13" menu4
		case "$menu4" in
			1)
				option3="port"; Prompt_Input "Port" option4
				if ! printf '%s\n' "$option4" | Is_Port; then echo "[*] $option4 Is Not A Valid Port"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			2)
				option3="ip"; Prompt_Input "IP" option4
				if ! printf '%s\n' "$option4" | Is_IP; then echo "[*] $option4 Is Not A Valid IP"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			3)
				option3="domain"; Prompt_Input "Domain" option4
				if [ -z "$option4" ]; then echo "[*] Domain Field Can't Be Empty - Please Try Again"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			4)
				option3="malware"; Prompt_Input "IP" option4
				if ! printf '%s\n' "$option4" | Is_IPRange; then echo "[*] $option4 Is Not A Valid IP/Range"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			5)
				option3="reason"; Prompt_Typed "option4" "Text" "Input Ban Reason Search Text:"
				if [ -z "$option4" ]; then echo "[*] Search Text Can't Be Empty"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			6) option3="manualbans"; break ;;
			7) option3="actions"; break ;;
			8)
				option3="device"; Prompt_Input "Local IP" option4
				if ! printf '%s\n' "$option4" | Is_IP; then echo "[*] $option4 Is Not A Valid IP"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			9) option3="reports"; break ;;
			10) option3="invalid"; break ;;
			11) Menu_Stats_Connections; break ;;
			12) option3="iot"; break ;;
			13) option3="firewall"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu4" ;;
		esac
	done
	if [ "$option3" != "connections" ]; then
		Menu_Stats_Result_Count
		if [ -n "$option4" ]; then option5="$menucount"; else option4="$menucount"; fi
		unset "menucount"
	fi
}

Menu_Stats_Remove() {
	option2="remove"
	while true; do
		Show_Menu "Select Logs To Remove:" \
			"Logs Containing Specific IP" \
			"Logs Containing Specific Port" \
			"Exit"
		Prompt_Input "1-2" menu3
		case "$menu3" in
			1)
				option3="ip"; Prompt_Typed "option4" "IP"
				if ! printf '%s\n' "$option4" | Is_IP; then echo "[*] $option4 Is Not A Valid IP"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			2)
				option3="port"; Prompt_Typed "option4" "Port"
				if ! printf '%s\n' "$option4" | Is_Port; then echo "[*] $option4 Is Not A Valid Port"; echo; unset "option3" "option4"; continue; fi
				break
			;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu3" ;;
		esac
	done
}

Menu_Stats() {
	option1="stats"
	while true; do
		Show_Menu "Select Statistics Option:" \
			"Display" \
			"Search" \
			"Remove" \
			"Reset" \
			"Exit"
		Prompt_Input "1-4" menu2
		case "$menu2" in
			1) Menu_Stats_Display; break ;;
			2) Menu_Stats_Search; break ;;
			3) Menu_Stats_Remove; break ;;
			4) option2="reset"; break ;;
			e|exit|back|menu) Return_To_Menu; break ;;
			*) Invalid_Option "$menu2" ;;
		esac
	done
}

Load_Menu() {
	Load_Config || return 1
	Display_Header "9"
	menupublicip="$(nvram get wan0_ipaddr)"
	printf '╔═════════════════════ System ══════════════════════════════════════════════════════════════════════════════╗\n'
	Print_Info_Row "Router Model"   "$(nvram get productid)"
	Print_Info_Row "Skynet Version" "$(Filter_Version < "$0") ($(Filter_Date < "$0"))"
	printf '║ └── %-16s │ %-82s ║\n' "SHA-256" "$(SHA256_Hash "$0")"
	Print_Info_Row "Install Dir"    "${skynetloc}"
	Print_Info_Row "FW Version"     "$(uname -o) v$(nvram get buildno)_$(nvram get extendno) (Kernel $(uname -r)) ($(uname -v | awk "{printf \"%s %s %s\n\", \$5,\$6,\$9}"))"
	Print_Info_Row "iptables"       "$(iptables --version)"
	Print_Info_Row "ipset"          "$(ipset -v 2>/dev/null | head -n1)"
	Print_Info_Row "WAN IP"         "$menupublicip"
	Print_Info_Row "WAN Info"       "${iface} - $(nvram get wan0_proto)"
	if [ -n "$countrylist" ]; then
		countries="$countrylist"
		if [ "${#countries}" -gt 82 ]; then
			countries="$(printf '%.81s+' "$countries")"
		fi
		Print_Info_Row "Banned Countries" "$countries"
	fi
	[ -n "$customlisturl" ] && Print_Info_Row "Custom Filter URL" "$customlisturl"
	printf '╚══════════════════════╧════════════════════════════════════════════════════════════════════════════════════╝\n\n\n'
	unset "menupublicip"
	if Read_Active_Lock; then
		Red "[*] Lock File Detected ($lockstatuscommand) (pid=$lockstatuspid, runtime=${lockstatusruntime}s)"
		Ylow '[*] Locked Processes Generally Take 1-2 Minutes To Complete And May Result In Temporarily "Failed" Tests'
		echo;echo
	fi
	unset "lockstatuscommand" "lockstatuspid" "lockstatusepoch" "lockstatusruntime"
	if ! Check_Connection >/dev/null 2>&1; then
		printf '%-35s | %-8s\n' "Internet Connectivity" "$(Red "[Failed]")"
	fi
	menufirewallstarthook="sh /jffs/scripts/firewall start skynetloc=${skynetloc} # Skynet"
	if ! Check_Skynet_Hook /jffs/scripts/firewall-start "$menufirewallstarthook"; then
		printf '%-35s | %-8s\n' "Firewall-Start Entry" "$(Red "[Failed]")"
	fi
	unset "menufirewallstarthook"
	if ! [ -w "${skynetloc}" ]; then
		printf '%-35s | %-8s\n' "Write Permission" "$(Red "[Failed]")"
	fi
	if Swap_Required && ! Check_Swap; then
		printf '%-35s | %-8s\n' "SWAP" "$(Red "[Failed]")"
	fi
	if ! Check_Cron; then
		printf '%-35s | %-8s\n' "Cron Jobs" "$(Red "[Failed]")"
	fi
	if ! Check_IPSets; then
		printf '%-35s | %-8s\n' "IPSets" "$(Red "[Failed]")"; nolog="1"; unset fail
	fi
	if ! Check_IPTables; then
		printf '%-35s | %-8s\n' "Firewall Rules" "$(Red "[Failed]")"; nolog="1"; unset fail
	fi
	if [ "$nolog" != "1" ]; then Print_Command_Summary "minimal"; fi
	unset "nolog"
	unset "option1" "option2" "option3" "option4" "option5" "option3list" "option4list"
	reloadmenu="1"
	Purge_Logs
	echo;echo
	while true; do
		Show_Menu "Select Menu Option" \
			"Unban" \
			"Ban" \
			"Malware Blacklist" \
			"Whitelist" \
			"Dynamic Rules" \
			"Import IP List" \
			"Save" \
			"Restart Skynet" \
			"Temporarily Disable Skynet" \
			"Update Skynet" \
			"Settings" \
			"Debug Options" \
			"Statistics" \
			"Install Skynet" \
			"Uninstall" \
			"Exit"
		Prompt_Input "1-15" menu
		case "$menu" in
			1)
				Menu_Unban
				break
			;;
			2)
				Menu_Ban
				break
			;;
			3)
				Menu_BanMalware
				break
			;;
			4)
				Menu_Whitelist
				break
			;;
			5)
				Menu_Rules
				break
			;;
			6)
				Menu_Import
				break
			;;
			7)
				Menu_Require_Running
				option1="save"
				break
			;;
			8)
				option1="restart"
				break
			;;
			9)
				option1="disable"
				break
			;;
			10)
				Menu_Update
				break
			;;
			11)
				Menu_Settings
				break
			;;
			12)
				Menu_Debug
				break
			;;
			13)
				Menu_Stats
				break
			;;
			14)
				option1="install"
				break
			;;
			15)
				option1="uninstall"
				break
			;;
			r|reload)
				Return_To_Menu
			;;
			e|exit)
				echo "[*] Exiting!"
				echo; exit 0
			;;
			*)
				Invalid_Option "$menu"
			;;
		esac
	done
}

#############
#- Startup -#
#############

if [ "$1" != "collect" ]; then printf '\033[?7l'; fi
if [ "$1" != "amtmupdate" ] && [ "$1" != "collect" ]; then
	clear
	sed -n -e '2,14p' -e '14q' "$0"
fi

if [ -L /tmp/skynet ] || ! mkdir -p /tmp/skynet || ! chmod 700 /tmp/skynet; then
	printf '%s\n' "[*] Unable To Secure Temporary Workspace - Exiting" >&2
	exit 1
fi
TMP_DIR="/tmp/skynet/tmp.$$"
rm -rf "$TMP_DIR"
mkdir -m 700 "$TMP_DIR" || { rm -rf "$TMP_DIR"; exit 1; }
mkdir -p /jffs/addons/shared-whitelists

skynetloc="$(awk '$1 == "sh" && $2 == "/jffs/scripts/firewall" && $3 == "start" {
	for (i = 4; i <= NF; i++) {
		if ($i ~ /^skynetloc=/) {
			sub(/^skynetloc=/, "", $i)
			print $i
			exit
		}
	}
}' /jffs/scripts/firewall-start 2>/dev/null)"
skynetcfg="${skynetloc}/skynet.cfg"
skynetlog="${skynetloc}/skynet.log"
skynetevents="${skynetloc}/events.log"
skynetrules="${skynetloc}/skynet.rules"
rulestatusmanifest="${skynetloc}/lists/rules/.manifest"
rulesdatadir="${skynetloc}/lists/rules/data"
RULE_REASON_INDEX="${skynetloc}/lists/rules/.reasons"
skynetipset="${skynetloc}/skynet.ipset"
LOCK_FILE="/tmp/skynet/state.lock"
FIREWALL_LOCK="/tmp/skynet/firewall.lock"
LOG_LOCK="/tmp/skynet/log.lock"
TIME_PENDING="/tmp/skynet/time.pending"
STARTUP_PENDING="/tmp/skynet/startup.pending"
STARTUP_READY="/tmp/skynet/startup.ready"
FIREWALL_READY="/tmp/skynet/firewall.ready"
DURABLE_PENDING="/tmp/skynet/snapshot.pending"
MAINTENANCE_STATUS="/tmp/skynet/maintenance.status"
MAINTENANCE_WEBUI_PENDING="/tmp/skynet/maintenance-webui.pending"
state_lock_held="0"
firewall_lock_held="0"
log_lock_held="0"
domaincachegrace="86400"
domainemptythreshold="2"

# Default to the NVRAM’s WAN interface name, but if the protocol is PPPoE, override to ppp0
iface="$(nvram get wan0_ifname)"
[ "$(nvram get wan0_proto)" = "pppoe" ] && iface="ppp0"

Set_Cleanup_Traps

# An interactive first run without an install directory enters the installer.
if [ -z "$skynetloc" ] && tty >/dev/null 2>&1; then
	set -- "install"
fi

stime="$(Uptime_Seconds)"
Find_Install_Dir "$@" || exit 1

# Scheduled collection exits before interactive setup and the command footer.
# Its dispatcher loads settings under the lock and uses the existing cursors
# to skip unchanged files and read only appended records.
if [ "$1" = "collect" ]; then
	[ -f "$skynetcfg" ] || exit 1
	Dispatch_Collect "$@"
	exit "$?"
fi

# Load saved defaults from the config file if it exists
if [ -f "$skynetcfg" ]; then
	Load_Config || exit 1
fi
# Display the interactive menu when no command argument is provided
if [ -z "$1" ]; then
	Load_Menu
fi

# Rebuild positional parameters from validated interactive menu choices.
if [ -n "$option1" ]; then
	SKYNET_ACTION_ORIGIN="menu"
	# Clear the original command before appending menu values.
	set --
	[ -z "$option1" ] || set -- "$@" "$option1"
	[ -z "$option2" ] || set -- "$@" "$option2"
	if [ "$option3list" = "1" ]; then
		# Menu list values were fully validated before splitting into the same
		# positional form accepted by non-interactive commands.
		for opt in $option3; do set -- "$@" "$opt"; done
	elif [ -n "$option3" ]; then
		set -- "$@" "$option3"
	fi
	if [ "$option4list" = "1" ]; then
		for opt in $option4; do set -- "$@" "$opt"; done
	elif [ -n "$option4" ]; then
		set -- "$@" "$option4"
	fi
	[ -z "$option5" ] || set -- "$@" "$option5"
	stime="$(Uptime_Seconds)"
	echo "[$] $0 $*"
fi

if [ "$1" != "amtmupdate" ]; then
	Display_Header "9"
fi

##############
#- Commands -#
##############

summaryoldips="${blacklist1count:-0}"
summaryoldranges="${blacklist2count:-0}"
Clean_Stale_Temp
Dispatch_Command "$@"
dispatchstatus="$?"
Display_Header "9"
if [ "$nolog" != "2" ] || [ "$webuisummary" = "1" ]; then Print_Command_Summary "$@"; echo; fi
commandstatus="${commandfailed:-$dispatchstatus}"
if [ "$commandstatus" = "0" ] && [ "$nocfg" != "1" ]; then Write_Config || commandstatus="1"; fi
if [ "$restartfirewall" = "1" ]; then
	# Startup/recovery hooks may need both locks; never wait for them while owning either.
	Release_Firewall_Lock
	Release_Lock
	if [ "$restartverify" = "1" ]; then
		Restart_Firewall_Confirmed || commandstatus="1"
	elif ! Restart_Firewall_Confirmed quiet; then
		Log error -s "Firewall Restart Failed - Run ( service restart_firewall )"
		commandstatus="1"
	fi
fi
if [ "$commandstatus" = "0" ]; then
	Record_Actions
else
	Publish_Failed_Actions || Log error -s "Failed To Record Action Failure"
fi
if [ "$1" = "start" ] && [ "$commandstatus" = "0" ]; then
	# Confirm protection before optional history migration, charts and downloads.
	# Large legacy logs on slower routers must not exhaust the updater's wait.
	Confirm_Firewall_Ready || commandstatus="1"
fi
if [ "$1" = "start" ] && [ "$commandstatus" = "0" ]; then
	if [ "${startupcollect:-0}" = "1" ]; then Purge_Logs "all" || true; fi
	Ensure_Startup_Stats
fi
if [ "$1" = "start" ] && [ "$commandstatus" = "0" ] && [ "${startupcountryrefresh:-0}" = "1" ]; then
	# Restore protection first, then use the normal country refresh transaction.
	Release_Lock
	SKYNET_ACTION_ORIGIN="system" "$0" ban country refresh \
		|| Log error -s "Country Source Refresh Failed - Retry Refresh Sources In The WebUI"
fi
if [ "$1" = "start" ] && [ "$commandstatus" = "0" ] && [ "${startupfeedrefresh:-0}" = "1" ]; then
	Release_Lock
	"$0" banmalware
	commandstatus="$?"
fi
if [ "$1" = "install" ] && [ "$commandstatus" = "0" ]; then
	echo "[i] Installation Complete"
	if Is_Enabled "$forcebanmalwareupdate"; then
		echo "[i] Check Initial Malware Update Status Under Updates In The WebUI"
	fi
fi
if [ -n "$reloadmenu" ]; then
	if [ "$restartfirewall" != "1" ]; then echo;echo; fi
	printf "[i] Press Enter To Continue..."
	read -r "_menucontinue"
	Return_To_Menu
fi
exit "$commandstatus"
