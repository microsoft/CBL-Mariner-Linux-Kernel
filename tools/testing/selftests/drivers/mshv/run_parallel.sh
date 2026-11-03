#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only

set -u

usage()
{
	echo "Usage: $0 [--random] <parallel-workers> <iterations-per-worker>"
	echo "Example: sudo $0 4 100"
	echo "Random order: sudo $0 --random 4 100"
	echo "Runs the adjacent mshv executable; retains one log per worker."
	echo "--random freshly shuffles all test cases for each worker iteration."
	echo "Random mode invokes mshv -r separately for each case and logs the order."
	echo "Reports before/after system memory usage in the same log directory."
	echo "Memory growth warnings use a 64 MiB threshold and do not fail tests."
	echo "Checks debugfs for new partitions remaining after up to 10 seconds of cleanup."
	echo "Remaining partitions fail the run; unavailable debugfs skips this check."
	echo "Avoid unrelated VM creation during the run: partition IDs are system-wide."
}

random_order=0
args=()
for arg in "$@"; do
	case $arg in
	--random)
		random_order=1
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		args+=("$arg")
		;;
	esac
done
set -- "${args[@]}"

if [[ $# != 2 ]]; then
	usage >&2
	exit 2
fi

for value in "$@"; do
	if [[ ! $value =~ ^[1-9][0-9]*$ ]] ||
	   ! number=$(printf '%d' "$value" 2>/dev/null) ||
	   [[ $number != "$value" ]]; then
		echo "Counts must be positive decimal integers within Bash's integer range." >&2
		exit 2
	fi
done

workers=$1
iterations=$2
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
test_binary=$script_dir/mshv

if [[ ! -x $test_binary ]]; then
	echo "Missing executable: $test_binary (build the selftest first)." >&2
	exit 1
fi

if ! command -v setsid >/dev/null 2>&1; then
	echo "setsid (util-linux) is required to manage test processes." >&2
	exit 1
fi
if ((random_order)) && ! command -v shuf >/dev/null 2>&1; then
	echo "shuf (coreutils) is required for --random." >&2
	exit 1
fi

log_dir=$(mktemp -d "${TMPDIR:-/tmp}/mshv-parallel.XXXXXX") || exit 1
log_dir=$(cd -- "$log_dir" && pwd) || exit 1
pids=()
partition_dir=/sys/kernel/debug/mshv/partition
partition_check_enabled=0

discover_tests()
{
	local status

	if "$test_binary" -l > "$log_dir/test-list.txt" 2>&1; then
		status=0
	else
		status=$?
	fi
	# Listing returns KSFT_SKIP without running any cases.
	if ((status != 0 && status != 4)); then
		echo "ERROR: Test discovery exited $status; see $log_dir/test-list.txt" >&2
		return 1
	fi
	if ! awk '
		function trim(s) {
			gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
			return s
		}
		function emit(    i, j) {
			for (i = 1; i <= test_count; i++) {
				if (variant_count) {
					for (j = 1; j <= variant_count; j++)
						print fixture "." variants[j] "." tests[i]
				} else {
					print fixture "." tests[i]
				}
			}
			delete variants
			delete tests
			variant_count = test_count = 0
		}
		/^#/ || /^-+$/ || /^[[:space:]]*$/ { next }
		{
			# Columns match test_harness_list_tests() in kselftest_harness.h.
			f = trim(substr($0, 1, 20))
			v = trim(substr($0, 22, 25))
			t = trim(substr($0, 48))
			if ((f != "" && f !~ /^[A-Za-z_][A-Za-z0-9_]*$/) ||
			    (v != "" && v !~ /^[A-Za-z_][A-Za-z0-9_]*$/) ||
			    (t != "" && t !~ /^[A-Za-z_][A-Za-z0-9_]*$/)) {
				invalid = 1
				exit 1
			}
			if (f != "") {
				emit()
				fixture = f
			}
			if (fixture == "") {
				invalid = 1
				exit 1
			}
			if (v != "")
				variants[++variant_count] = v
			if (t != "")
				tests[++test_count] = t
		}
		END { if (!invalid) emit() }
	' "$log_dir/test-list.txt" > "$log_dir/tests.txt" ||
	   [[ ! -s $log_dir/tests.txt ]]; then
		echo "ERROR: Cannot discover test names; see $log_dir/test-list.txt" >&2
		return 1
	fi
}

snapshot_memory()
{
	local snapshot=$log_dir/memory-$1.txt

	if ! cat /proc/meminfo > "$snapshot" ||
	   ! awk '
		$1 == "MemTotal:" && $2 ~ /^[0-9]+$/ && $3 == "kB" {
			total = $2
		}
		$1 == "MemAvailable:" && $2 ~ /^[0-9]+$/ && $3 == "kB" {
			available = 1
		}
		END { exit !(total > 0 && available) }
	   ' "$snapshot"; then
		echo "ERROR: Cannot capture valid system memory usage: $snapshot" >&2
		return 1
	fi
}

snapshot_partitions()
{
	local snapshot=$log_dir/partitions-$1.txt

	if ! (
		set -o pipefail
		find "$partition_dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
			LC_ALL=C sort
	) > "$snapshot"; then
		echo "ERROR: Cannot capture MSHV partitions: $snapshot" >&2
		return 1
	fi
}

prepare_partition_check()
{
	if [[ ! -d $partition_dir || ! -r $partition_dir || ! -x $partition_dir ]]; then
		echo "SKIP: Partition check unavailable; mount debugfs and run as root with MSHV debugfs support." \
			> "$log_dir/partitions-summary.txt"
		cat "$log_dir/partitions-summary.txt"
		return 0
	fi

	snapshot_partitions before || return 1
	partition_check_enabled=1
}

report_partitions()
{
	local attempt
	local remaining=$log_dir/partitions-remaining.txt
	local summary=$log_dir/partitions-summary.txt

	((partition_check_enabled)) || return 0

	for ((attempt = 0; attempt <= 10; attempt++)); do
		if ((attempt)); then
			sleep 1
		fi
		snapshot_partitions after || return 1
		if ! LC_ALL=C comm -13 "$log_dir/partitions-before.txt" \
			"$log_dir/partitions-after.txt" > "$remaining"; then
			echo "ERROR: Cannot compare MSHV partitions." >&2
			return 1
		fi
		[[ -s $remaining ]] || break
	done

	if [[ -s $remaining ]]; then
		{
			echo "ERROR: Possible partition leak: new IDs remain after 10 seconds of cleanup:"
			cat "$remaining"
			echo "Other VM activity can also create these IDs; inspect the remaining partitions."
		} > "$summary"
		cat "$summary"
		return 1
	fi

	{
		echo "PASS: No new MSHV partition IDs remain after worker cleanup."
		echo "Debugfs removal precedes memory withdrawal; this does not prove all memory was freed."
	} > "$summary"
	cat "$summary"
}

report_memory()
{
	snapshot_memory after || return 1
	if ! awk '
		function row(name) {
			if (!(name in before) || !(name in after)) {
				printf "%-20s %12s %12s %12s\n", name, "n/a", "n/a", "n/a"
				return
			}
			printf "%-20s %12.2f %12.2f %+12.2f\n", name,
				before[name] / 1024, after[name] / 1024,
				(after[name] - before[name]) / 1024
		}
		function warn(name, delta) {
			printf "WARNING: %s changed by %+.2f MiB.\n", name, delta / 1024
			warnings++
		}
		FNR == NR {
			if ($3 == "kB") {
				sub(/:$/, "", $1)
				before[$1] = $2
			}
			next
		}
		$3 == "kB" {
			sub(/:$/, "", $1)
			after[$1] = $2
		}
		END {
			threshold = 64 * 1024
			if ("SwapTotal" in before && "SwapFree" in before)
				before["SwapUsed"] = before["SwapTotal"] - before["SwapFree"]
			if ("SwapTotal" in after && "SwapFree" in after)
				after["SwapUsed"] = after["SwapTotal"] - after["SwapFree"]

			print "\nSystem memory comparison (MiB; change = after - before):"
			printf "%-20s %12s %12s %12s\n", "Metric", "Before", "After", "Change"
			n = split("MemTotal MemAvailable AnonPages Shmem Cached Buffers Slab SReclaimable SUnreclaim KernelStack PageTables SecPageTables Percpu VmallocUsed Unevictable Mlocked SwapUsed", names, " ")
			for (i = 1; i <= n; i++)
				row(names[i])

			print "\nWarning threshold: 64 MiB (cache growth alone is not flagged)."
			if (before["MemTotal"] != after["MemTotal"]) {
				print "WARNING: Total RAM changed; memory comparisons may be affected."
				warnings++
			}
			delta = after["MemAvailable"] - before["MemAvailable"]
			if (delta <= -threshold)
				warn("MemAvailable", delta)
			n = split("AnonPages Shmem SUnreclaim KernelStack PageTables SecPageTables Percpu VmallocUsed Unevictable Mlocked SwapUsed", names, " ")
			for (i = 1; i <= n; i++) {
				name = names[i]
				if (name in before && name in after &&
				    after[name] - before[name] >= threshold)
					warn(name, after[name] - before[name])
			}
			if (!warnings)
				print "No memory changes exceeded the warning criteria."
			print "These are system-wide snapshots, not proof of an MSHV leak."
			print "Other workloads, caches and delayed cleanup can affect the comparison."
			print "Warnings do not change the test exit status; smaller leaks may go undetected."
		}
	' "$log_dir/memory-before.txt" "$log_dir/memory-after.txt" \
		> "$log_dir/memory-summary.txt"; then
		echo "ERROR: Cannot generate memory comparison." >&2
		return 1
	fi
	cat "$log_dir/memory-summary.txt"
}

stop_workers()
{
	trap '' INT TERM
	if (( ${#pids[@]} )); then
		kill -TERM "${pids[@]}" 2>/dev/null || :
		wait "${pids[@]}" 2>/dev/null || :
	fi
	report_partitions || :
	report_memory || :
	echo "Interrupted. Logs: $log_dir" >&2
	exit "$1"
}

trap 'stop_workers 130' INT
trap 'stop_workers 143' TERM

run_worker()
{
	local worker=$1 iteration status case_status test failed=0 test_pid=
	local log=$log_dir/worker-$worker.log
	local order_file=$log_dir/worker-$worker-order.txt

	# shellcheck disable=SC2329 # Invoked by the worker's signal traps.
	stop_test()
	{
		local pid

		trap '' INT TERM
		if [[ -n $test_pid ]]; then
			# The harness places each test case in a separate process group.
			while read -r pid; do
				kill -TERM "$pid" 2>/dev/null || :
			done < <(ps -s "$test_pid" -o pid= 2>/dev/null)
			kill -TERM "$test_pid" 2>/dev/null || :
			wait "$test_pid" 2>/dev/null || :
		fi
		exit "$1"
	}

	trap 'stop_test 130' INT
	trap 'stop_test 143' TERM
	cd -- "$script_dir" || return 1

	run_test()
	{
		local result

		setsid "$test_binary" "$@" >> "$log" 2>&1 &
		test_pid=$!
		if wait "$test_pid"; then
			result=0
		else
			result=$?
		fi
		test_pid=
		return "$result"
	}

	for ((iteration = 0; iteration < iterations; iteration++)); do
		printf '\n=== Worker %s, iteration %s/%s ===\n' \
			"$worker" "$((iteration + 1))" "$iterations" >> "$log"
		status=0
		if ((random_order)); then
			if ! shuf "$log_dir/tests.txt" > "$order_file"; then
				echo "ERROR: Cannot shuffle tests for worker $worker." >&2
				return 1
			fi
			while IFS= read -r test; do
				printf '\n--- Test %s ---\n' "$test" >> "$log"
				if run_test -r "$test"; then
					case_status=0
				else
					case_status=$?
				fi
				printf 'Test %s: exit %s\n' "$test" "$case_status" >> "$log"
				# A skipped case is not a failed suite iteration.
				if ((case_status != 0 && case_status != 4)); then
					status=1
				fi
			done < "$order_file"
		elif run_test; then
			status=0
		else
			status=$?
		fi
		if ((status)); then
			failed=1
		fi
		printf 'Worker %s, iteration %s/%s: exit %s\n' \
			"$worker" "$((iteration + 1))" "$iterations" "$status" |
			tee -a "$log"
	done

	return "$failed"
}

if ((random_order)); then
	discover_tests || exit 1
fi
snapshot_memory before || exit 1
prepare_partition_check || exit 1
echo "Starting $workers workers, $iterations iterations each. Logs: $log_dir"
for ((worker = 0; worker < workers; worker++)); do
	run_worker "$((worker + 1))" &
	pids+=("$!")
done

failed_workers=0
for pid in "${pids[@]}"; do
	if ! wait "$pid"; then
		((failed_workers += 1))
	fi
done
pids=()

echo "Completed: $failed_workers/$workers workers had unsuccessful iterations."
partition_failed=0
report_partitions || partition_failed=1
memory_failed=0
report_memory || memory_failed=1
echo "Logs: $log_dir"
((failed_workers == 0 && memory_failed == 0 && partition_failed == 0))
