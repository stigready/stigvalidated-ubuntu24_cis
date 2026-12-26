# frozen_string_literal: true
#
# Hosts for the OVAL evaluator.
#
# The evaluator never touches a machine directly; it asks a Host. Two implement the same
# interface:
#
#   InspecHost   the guest, through cinc-auditor's command/file resources (local or SSH).
#                Linux + GNU userland, which is every image we build.
#   FixtureHost  a committed directory tree plus facts.json. The fixture suite checks
#                passing and failing results for each primitive.
#
# Fixtures exercise the OVAL logic, not the probes' shell commands. The probes are exercised
# by live-guest runs, and the per-rule agreement with OpenSCAP on every build is what catches
# a probe that reads the machine differently from OpenSCAP.

require "json"
require "shellwords"
require "find"

module OvalEval
  TYPE_WORDS = { "f" => "regular", "d" => "directory", "l" => "symbolic link",
                 "c" => "character special", "b" => "block special", "p" => "named pipe",
                 "s" => "socket" }.freeze

  # The sockets OpenSCAP's inetlisteningservers probe reports, parsed the way it parses them
  # (src/OVAL/probes/unix/linux/inetlisteningservers_probe.c): EVERY row of /proc/net/{tcp,tcp6}
  # as tcp and of {udp,udp6,raw,raw6} as udp -- whatever the socket state, so not only LISTEN --
  # with the address as inet_ntop writes it and the owner found through /proc/<pid>/fd. Both
  # hosts feed it the same kernel text, so the fixtures prove the parsing as well as the logic.
  module InetSockets
    module_function

    TABLES = { "tcp" => "tcp", "tcp6" => "tcp", "udp" => "udp", "udp6" => "udp",
               "raw" => "udp", "raw6" => "udp" }.freeze

    # tables: { "tcp" => text of /proc/net/tcp, ... } (an absent table is absent, as when IPv6
    # is disabled); owners: { inode => { pid:, program_name:, user_id: } }.
    def parse(tables, owners)
      raise EvalError, "/proc/net/tcp could not be read -- no socket table, not no sockets" unless tables["tcp"]

      TABLES.keys.flat_map do |t|
        next [] unless (body = tables[t])

        body.each_line.drop(1).map do |l|
          f = l.split
          next nil if f.size < 10

          la, lp = f[1].split(":")
          ra, rp = f[2].split(":")
          next nil unless la && lp && ra && rp

          laddr = addr(la)
          raddr = addr(ra)
          lport = lp.to_i(16)
          rport = rp.to_i(16)
          rec = { protocol: TABLES[t], local_address: laddr, local_port: lport.to_s,
                  local_full_address: "#{laddr}:#{lport}", foreign_address: raddr,
                  foreign_port: rport.to_s, foreign_full_address: "#{raddr}:#{rport}" }
          o = owners[f[9]]
          o ? rec.merge(program_name: o[:program_name].to_s, pid: o[:pid].to_s, user_id: o[:user_id].to_s) : rec
        end.compact
      end
    end

    # The kernel prints each 32-bit word in host byte order: little-endian on x86_64 and aarch64,
    # the only architectures we build.
    def addr(hex)
      raise EvalError, "socket address #{hex.inspect} is not hex" unless hex.match?(/\A\h+\z/)

      bytes = hex.scan(/\h{8}/).map { |w| [w.to_i(16)].pack("V") }.join.bytes
      bytes.size == 4 ? bytes.join(".") : ntop6(bytes)
    end

    # glibc inet_ntop for AF_INET6: the longest run (first on a tie) of two or more zero words
    # becomes ::, and an IPv4-compatible or -mapped address ends in dotted quad.
    def ntop6(b)
      w = b.each_slice(2).map { |hi, lo| (hi << 8) | lo }
      best_at, best_len, i = nil, 0, 0
      while i < 8
        if w[i].zero?
          j = i
          j += 1 while j < 8 && w[j].zero?
          best_at, best_len = i, j - i if j - i > best_len
          i = j
        else
          i += 1
        end
      end
      best_at = nil if best_len < 2
      out = +""
      8.times do |k|
        if best_at && k >= best_at && k < best_at + best_len
          out << ":" if k == best_at
          next
        end
        out << ":" unless k.zero?
        if k == 6 && best_at&.zero? && (best_len == 6 || (best_len == 5 && w[5] == 0xffff))
          out << b[12, 4].join(".")
          break
        end
        out << w[k].to_s(16)
      end
      out << ":" if best_at && best_at + best_len == 8
      out
    end

    # Owners from `/proc/<pid>/fd <link>` lines, /proc/<pid>/stat lines and `<path>:Uid: r e s f`
    # lines. The first process (lowest pid, /proc's order) holding an inode owns it; kernel
    # threads (pid 2 and its children) are skipped, as OpenSCAP skips them.
    def owners(fd_lines, stat_lines, uid_lines)
      comm, euid = {}, {}
      stat_lines.each do |l|
        m = l.match(/\A(\d+) \((.*)\) \S (\d+)/m) or next
        next if m[1] == "2" || m[3] == "2"

        comm[m[1]] = m[2][0, 15]
      end
      uid_lines.each do |l|
        m = l.match(%r{\A/proc/(\d+)/status:Uid:\s+\d+\s+(\d+)}) and euid[m[1]] = m[2]
      end
      fd_lines.filter_map do |l|
        m = l.match(%r{\A/proc/(\d+)/fd (?:socket:\[(\d+)\]|\[0000\]:(\d+))}) or next
        next unless comm.key?(m[1])

        [m[2] || m[3], m[1].to_i]
      end.sort_by { |_, pid| pid }.each_with_object({}) do |(inode, pid), h|
        h[inode] ||= { pid: pid, program_name: comm[pid.to_s], user_id: euid.fetch(pid.to_s, "0") }
      end
    end
  end

  class InspecHost
    # One record per path, NUL-terminated, the path LAST: a file name may hold a newline or a tab (only NUL and /
    # are impossible), and a name like "x\n/etc/shadow\tfile\t0..." in a walked directory forged a record --
    # and, through find_stats, a cached stat -- for a path it does not name.
    FMT = "%y\\t%U\\t%G\\t%m\\t%s\\t%T@\\t%p\\0"

    def initialize(inspec)
      @inspec = inspec
      @cache = {}
    end

    # Every probe runs as ONE shell command. Under `--sudo`, cinc-auditor's transport prefixes
    # the command with sudo, so a compound (if/then, `;`, pipes) would run only its first word
    # privileged: /etc/shadow became unreadable and 37 of 413 STIG rules disagreed with OpenSCAP
    # the moment the lane stopped logging in as root. Without sudo this is equivalent.
    #
    # A probe that could not run is not a probe that found nothing: an empty answer from a
    # failed `rpm -qa` makes every none_exist rule pass. So the guest is checked once for root
    # (an unprivileged scan reads empty files), and `strict: true` commands -- the ones whose
    # exit status is 0 whenever they work -- raise EvalError on any other status. The control
    # then errors; it never passes on silence.
    def run(cmd)
      preflight!
      r = @inspec.command(wire(cmd))
      rc = r.exit_status.to_i
      # 126/127: the command could not be executed at all (missing tool, not executable). That is
      # never "found nothing" -- it would make every none_exist rule over it pass.
      raise EvalError, "guest command could not run (exit #{rc}): #{cmd[0, 80]}" if [126, 127].include?(rc)

      [r.stdout.to_s, rc]
    end

    # The string the transport sends: `sh -c` and the command, escaped once more. The guest's login shell
    # receives this whole string as one argument (sshd runs `$SHELL -c <it>`), and Linux caps a single
    # argument at 128 KiB (MAX_ARG_STRLEN), so a command's size is this string's size, not cmd's.
    def wire(cmd) = "sh -c #{Shellwords.escape(cmd)}"

    def sh(cmd, strict: false)
      out, rc = run(cmd)
      raise EvalError, "guest command failed (exit #{rc}): #{cmd[0, 80]}" if strict && rc != 0

      out
    end

    # Evaluation needs root and a working package database / procfs, or its empty answers
    # would be read as compliance. Checked once; the failure is kept and re-raised.
    def preflight!
      return if @preflight == :ok
      raise EvalError, @preflight if @preflight

      r = @inspec.command("sh -c #{Shellwords.escape("id -u")}")
      @preflight = if r.exit_status.to_i != 0 || r.stdout.to_s.strip != "0"
                     "guest preflight failed: commands must run as root (pass --sudo and a working sudo " \
                       "password); got uid #{r.stdout.to_s.strip.inspect}, exit #{r.exit_status}"
                   else
                     :ok
                   end
      raise EvalError, @preflight unless @preflight == :ok
    end

    def parse_find(out)
      out.split("\0").map do |l|
        y, u, g, m, s, t, p = l.split("\t", 7)
        next nil if p.nil? || p.empty? || y.nil?

        { path: p, type: TYPE_WORDS.fetch(y, y), uid: u, gid: g, mode: m.to_i(8), size: s,
          mtime: t.to_s.split(".").first }
      end.compact
    end

    # Every lookup below is memoised for the run: many rules read the same files
    # (sshd_config, login.defs, the PAM stacks), and each uncached read or stat is an SSH round
    # trip -- 417 STIG controls took 12.8 minutes before this. The guest does not change during
    # a scan, so a cached answer is the same answer. nil results are cached too.
    def memo(key)
      return @cache[key] if @cache.key?(key)

      @cache[key] = yield
    end

    def find(dir, max_depth:, min_depth: 0, type: nil, same_fs: false, follow: false)
      opts = { max_depth: max_depth, min_depth: min_depth, type: type, same_fs: same_fs, follow: follow }
      memo(find_key(dir, opts)) do
        cmd = find_cmd(dir, opts)
        label = "#{dir} #{cmd[3..-3].join(" ")}"
        out = Timing.measure("find.guest", label) { sh("#{cmd.join(" ")} 2>/dev/null") }
        recs = Timing.measure("find.parse", label) { parse_find(out) }
        find_stats(dir, recs, follow)
      end
    end

    # find(d, ...) for every d in dirs, as {d => records}, in as few round trips as the command
    # line allows. Each directory still gets its own `find` with the same arguments, so each
    # listing is exactly what find(d) returns; the commands only share one shell call. A
    # recursive file object lists every directory it reaches: thousands of them under /usr/lib,
    # and one SSH round trip each was nearly all of a STIG scan's time.
    #
    # The budget is the size of wire(command), the string the guest's login shell receives as one argument
    # (Linux: at most 128 KiB). Escaping happens twice (find_cmd escapes the path; wire escapes the command),
    # so a path of newlines grows 7x and a batch measured before escaping could exceed 128 KiB: exec failed
    # and the control errored. Shellwords.escape works character by character, so a
    # batch's wire size is "sh -c " plus each part's escaped size plus the escaped "true".
    # 60,000 leaves room for the transport's own prefix (sudo -S, the password echo).
    FIND_BATCH_BYTES = 60_000
    # printf '\036\000': a NUL-terminated record of its own separates two listings. A real record always holds
    # tabs, so none can be this one.
    FIND_MARK = "\x1e"
    FIND_SEP = "printf '\\036\\000'; "

    def find_many(dirs, max_depth:, min_depth: 0, type: nil, same_fs: false, follow: false)
      opts = { max_depth: max_depth, min_depth: min_depth, type: type, same_fs: same_fs, follow: follow }
      dirs = dirs.uniq
      todo = dirs.reject { |d| @cache.key?(find_key(d, opts)) }
      empty = wire("true").bytesize # a batch is its parts, then `true`
      batches = []
      cur = []
      size = empty
      todo.each do |d|
        # A find that could not run (126/127: missing, not executable) ends the whole batch with its status, so
        # run() raises: `; true` alone turned it into an empty listing, and every none_exist rule over the walk
        # passed unchecked. Any other status (a directory that vanished) is ignored, as
        # find(d) ignores it.
        part = "#{FIND_SEP}#{find_cmd(d, opts).join(" ")} 2>/dev/null || { r=$?; [ $r -lt 126 ] || exit $r; }; "
        cost = Shellwords.escape(part).bytesize
        # one part always fits: find can only start from a path under PATH_MAX (4,096 bytes), which is
        # at most about 29 KB on the wire even if every byte is a newline
        if !cur.empty? && size + cost > FIND_BATCH_BYTES
          batches << cur
          cur = []
          size = empty
        end
        cur << [d, part]
        size += cost
      end
      batches << cur unless cur.empty?
      batches.each do |batch|
        label = "#{batch.size} dirs from #{batch.first[0]}"
        # `true` last: a directory that vanished makes its find exit non-zero, as find(d) ignores
        out = Timing.measure("find.guest", label) { sh("#{batch.map(&:last).join}true") }
        parts = out.split("\0", -1).slice_before(FIND_MARK).to_a
        parts = parts.drop(1) if parts.first && parts.first.first != FIND_MARK # anything before the first mark
        parts = parts.map { |recs| recs.drop(1).reject(&:empty?).map { |r| "#{r}\0" }.join }
        unless parts.size == batch.size
          raise EvalError, "batched find returned #{parts.size} listings for #{batch.size} directories"
        end

        Timing.measure("find.parse", label) do # returns every record, so the log counts them
          batch.zip(parts).flat_map do |(d, _), o|
            @cache[find_key(d, opts)] = find_stats(d, parse_find(o), follow)
          end
        end
      end
      dirs.to_h { |d| [d, @cache.fetch(find_key(d, opts))] }
    end

    def find_key(dir, opts)
      [:find, dir, opts[:max_depth], opts[:min_depth], opts[:type], opts[:same_fs], opts[:follow]]
    end

    def find_cmd(dir, opts)
      cmd = ["find"]
      # -H: a starting point that is a symlink to a directory is walked as that directory, as
      # OpenSCAP's fts does (FTS_COMFOLLOW); below it nothing is followed unless -L.
      cmd << (opts[:follow] ? "-L" : "-H")
      cmd << Shellwords.escape(dir)
      # global options first
      cmd << "-xdev" if opts[:same_fs]
      cmd += ["-mindepth", opts[:min_depth].to_s]
      cmd += ["-maxdepth", opts[:max_depth].to_s] if opts[:max_depth].to_i >= 0
      # a walk from / never descends the kernel pseudo-filesystems
      cmd << "\\( -path /proc -o -path /sys \\) -prune -o" if dir == "/"
      cmd += ["-type", "d"] if opts[:type] == "d"
      cmd + ["-printf", Shellwords.escape(FMT)]
    end

    # a find already stat'ed every path it returned (lstat unless -L; -H stats the start point
    # through its link, so that one record is not an lstat)
    def find_stats(dir, recs, follow)
      recs.each { |r| @cache[[:stat, r[:path]]] ||= r unless r[:path] == dir } unless follow
      recs
    end

    def stat(path)
      memo([:stat, path]) do
        parse_find(sh("find #{Shellwords.escape(path)} -maxdepth 0 -printf #{Shellwords.escape(FMT)} 2>/dev/null")).first
      end
    end

    def stat_follow(path)
      memo([:stat_follow, path]) do
        parse_find(sh("find -L #{Shellwords.escape(path)} -maxdepth 0 -printf #{Shellwords.escape(FMT)} 2>/dev/null")).first
      end
    end

    # One round trip.
    def read(path)
      memo([:read, path]) do
        # exit 3: no such regular file (nil); 0: content; anything else: it exists and could not
        # be read -- an error, never an empty file.
        qp = Shellwords.escape(path)
        out, rc = run("if [ -f #{qp} ]; then cat -- #{qp} 2>/dev/null || exit 4; else exit 3; fi")
        raise EvalError, "#{path} exists but could not be read (exit #{rc})" unless [0, 3].include?(rc)

        rc.zero? ? out : nil
      end
    end

    def canonical(path)
      memo([:canonical, path]) do
        out = sh("readlink -f -- #{Shellwords.escape(path)} 2>/dev/null").chomp
        out.empty? ? nil : out
      end
    end

    def acl?(path)
      memo([:acl, path]) do
        !sh("getfacl --absolute-names --skip-base -- #{Shellwords.escape(path)} 2>/dev/null").strip.empty?
      end
    end

    def rpms
      @cache[:rpms] ||= sh("rpm -qa --qf '%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SIGPGP:pgpsig}\\n' 2>/dev/null", strict: true)
                        .each_line.map do |l|
        n, e, v, r, a, sig = l.chomp.split("\t")
        next nil if n.nil?

        { name: n, epoch: e == "(none)" ? "0" : e, version: v, release: r, arch: a,
          keyid: sig.to_s[/Key ID (\h+)/i, 1].to_s.downcase }
      end.compact
    end

    def debs
      @cache[:debs] ||= sh("dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\n' 2>/dev/null", strict: true)
                        .each_line.map do |l|
        st, n, evr, a = l.chomp.split("\t")
        next nil unless st.to_s.start_with?("ii")

        e, rest = evr.include?(":") ? evr.split(":", 2) : ["0", evr]
        v, r = rest.include?("-") ? [rest[0...rest.rindex("-")], rest[(rest.rindex("-") + 1)..]] : [rest, ""]
        { name: n, epoch: e, version: v, release: r, arch: a, evr: "#{e}:#{rest}" }
      end.compact
    end

    def sysctls
      # sysctl -a exits nonzero when a key is unreadable, so an empty table -- not the status --
      # is the sign it did not run.
      @cache[:sysctl] ||= begin
        t = sh("sysctl -a 2>/dev/null").each_line.each_with_object({}) do |l, h|
          k, v = l.chomp.split(" = ", 2)
          h[k] = v.to_s if k
        end
        raise EvalError, "sysctl -a returned nothing" if t.empty?

        t
      end
    end

    def mounts
      @cache[:mounts] ||= sh("cat /proc/mounts", strict: true).each_line.map do |l|
        dev, mp, fs, opts = l.split
        next nil unless opts

        { device: unoctal(dev), mount_point: unoctal(mp), fs_type: fs, options: opts.split(",") }
      end.compact
    end

    def unoctal(s)
      s.gsub(/\\([0-7]{3})/) { Regexp.last_match(1).to_i(8).chr }
    end

    def units
      @cache[:units] ||= begin
        a = sh("systemctl list-unit-files --no-legend --no-pager --plain 2>/dev/null", strict: true)
        b = sh("systemctl list-units --all --no-legend --no-pager --plain 2>/dev/null", strict: true)
        (a + b).each_line.map { |l| l.split.first }.compact.uniq
      end
    end

    def unit_property(unit, prop)
      sh("systemctl show #{Shellwords.escape(unit)} -p #{Shellwords.escape(prop)} --value 2>/dev/null").chomp
    end

    def unit_dependencies(unit)
      sh("systemctl list-dependencies --all --plain --no-legend --no-pager #{Shellwords.escape(unit)} 2>/dev/null")
        .each_line.map { |l| l.gsub(/[^\x21-\x7e]/, " ").strip.split.last }.compact.drop(1).uniq
    end

    def uname
      @cache[:uname] ||= begin
        k = %w[m n s r v p]
        vals = sh("uname -m; uname -n; uname -s; uname -r; uname -v; uname -p", strict: false).lines.map(&:chomp)
        raise EvalError, "uname returned #{vals.size} fields, expected 6" unless vals.size == 6
        k.zip(vals).to_h.transform_keys(&:to_sym)
      end
    end

    def environment
      @cache[:env] ||= sh("env").each_line.each_with_object({}) do |l, h|
        k, v = l.chomp.split("=", 2)
        h[k] = v.to_s if k && !k.empty?
      end
    end

    def now
      @cache[:now] ||= sh("date +%s").strip
    end

    def selinux_context(path)
      memo([:selinux, path]) { selinux_context_uncached(path) }
    end

    def selinux_context_uncached(path)
      out = sh("stat -c %C -- #{Shellwords.escape(path)} 2>/dev/null").strip
      out.empty? || out == "?" ? nil : out
    end

    # [{path:, flags: "S.5....T." | "missing", attr: "c"|"d"|"g"|"l"|"r"|nil, name:}]
    # `rpm -V` exits non-zero whenever a file differs, so its status alone cannot tell a finding from a failure.
    # Every line it prints must be a file line; anything else (a database error, garbage) and a non-zero exit with no
    # file line are errors, never "no file differs" (review 2026-12-02). One exception, for a named package only: rpm's
    # exact `package <name> is not installed`, alone, is an object with no items, as OpenSCAP's rpmverifyfile probe
    # finds no rpmdb entry and collects none (a none_exist test on cronie passes on a guest without cronie; review of
    # #125). Under `-a` that line cannot occur and still raises. File checks only, as OpenSCAP's probe does: no
    # dependency or %verify script output. Lines are chomped first: the patterns end in \z, and before this every
    # newline-terminated line, so every line rpm prints, was dropped.
    def rpm_verify(names, nodigest:, noghost:)
      opts = %w[--nodeps --noscripts]
      opts << "--nofiledigest" if nodigest
      opts << "--noghost" if noghost
      targets = names ? names.map { |n| [Shellwords.escape(n), n] } : [["-a", nil]]
      targets.flat_map do |t, raw|
        name = raw.nil? ? nil : t
        out, rc = run("rpm -V #{opts.join(" ")} #{t} 2>/dev/null")
        lines = out.each_line.map(&:chomp).reject { |l| l.strip.empty? }
        next [] if !raw.nil? && rc != 0 && lines == ["package #{raw} is not installed"]

        rows = lines.map do |l|
          if (m = l.match(/\Amissing\s+([cdglr])?\s*(\/.*)\z/))
            { path: m[2].strip, flags: "missing", attr: m[1], name: name }
          elsif (m = l.match(/\A([.?SM5DLUGTP]{9})\s+([cdglr])?\s*(\/.*)\z/))
            { path: m[3].strip, flags: m[1], attr: m[2], name: name }
          else
            raise EvalError, "rpm -V #{t}: unexpected output #{l.strip[0, 80].inspect} (exit #{rc})"
          end
        end
        raise EvalError, "rpm -V #{t} failed (exit #{rc}) and reported no file" if rc != 0 && rows.empty?

        rows
      end
    end

    def hash(path, algo)
      memo([:hash, path, algo]) { hash_uncached(path, algo) }
    end

    def hash_uncached(path, algo)
      out = sh("#{algo}sum -- #{Shellwords.escape(path)} 2>/dev/null").split.first
      out.to_s.empty? ? nil : out
    end

    def interfaces
      @cache[:ifaces] ||= sh("ip -o link show 2>/dev/null", strict: true).each_line.map do |l|
        m = l.match(/\A\d+:\s+([^:@]+)[^<]*<([^>]*)>/) or next nil
        { name: m[1], flags: m[2].split(",") }
      end.compact
    end

    # One round trip: the socket tables, then which process holds each socket inode. Only
    # /proc and base tools (find, cat, grep), so it needs no package on Ubuntu or RHEL 8-10 --
    # and it reads exactly what OpenSCAP reads (`ss` would filter and reformat). A table that
    # exists but cannot be read exits 4; the trailing marker proves the command ran to the end.
    INET_CMD = "for t in tcp tcp6 udp udp6 raw raw6; do if [ -e /proc/net/$t ]; then echo \"@@table $t\"; " \
               "cat /proc/net/$t || exit 4; fi; done; echo @@fd; " \
               "find /proc/[0-9]*/fd -mindepth 1 -maxdepth 1 \\( -lname 'socket:*' -o -lname '[[]0000[]]:*' \\) " \
               "-printf '%h %l\\n' 2>/dev/null; echo @@stat; cat /proc/[0-9]*/stat 2>/dev/null; echo; " \
               "echo @@uid; grep -H '^Uid:' /proc/[0-9]*/status 2>/dev/null; echo @@end"

    def inet_sockets
      @cache[:inet] ||= begin
        out, rc = run(INET_CMD)
        raise EvalError, "socket tables could not be read (exit #{rc})" unless rc.zero? && out.end_with?("@@end\n")

        sec = { "fd" => [], "stat" => [], "uid" => [] }
        tables = {}
        cur = nil
        out.each_line do |l|
          if (m = l.match(/\A@@table (\w+)\n\z/))
            cur = tables[m[1]] = +""
          elsif (m = l.match(/\A@@(fd|stat|uid|end)\n\z/))
            cur = sec[m[1]]
          elsif cur
            cur << l
          end
        end
        InetSockets.parse(tables, InetSockets.owners(sec["fd"], sec["stat"], sec["uid"]))
      end
    end
  end

  # A fixture is a directory: `root/` mirrors the guest filesystem, `facts.json` states
  # everything a file tree cannot (ownership, modes, packages, sysctl, units, mounts...).
  # Ownership and modes come ONLY from facts.json -- defaults uid/gid 0, files 0644, dirs 0755
  # -- so a fixture means the same thing on every checkout.
  class FixtureHost
    # facts.json may name a parent fixture with "_extends": the child's root/ overlays the
    # parent's, and its facts override the parent's key by key -- except "rpms" (appended,
    # child wins on name) and "stat" (merged per path).
    def initialize(dir)
      @dir = File.expand_path(dir)
      f = File.join(@dir, "facts.json")
      own = File.exist?(f) ? JSON.parse(File.read(f)) : {}
      @roots = [File.join(@dir, "root")]
      @facts = own
      return unless (parent = own["_extends"])

      up = FixtureHost.new(File.expand_path(parent, File.dirname(@dir)))
      @roots += up.roots
      pf = up.facts
      own_names = (own["rpms"] || []).map { |r| r["name"] }
      @facts = pf.merge(own)
      @facts["rpms"] = (pf["rpms"] || []).reject { |r| own_names.include?(r["name"]) } + (own["rpms"] || [])
      @facts["stat"] = (pf["stat"] || {}).merge(own["stat"] || {})
    end

    attr_reader :roots, :facts

    def real(path)
      @roots.map { |r| File.join(r, path) }.find { |p| File.exist?(p) || File.symlink?(p) } ||
        File.join(@roots.first, path)
    end

    def rec(path)
      st = File.lstat(real(path))
      type = if st.symlink? then "symbolic link"
             elsif st.directory? then "directory"
             elsif st.file? then "regular"
             else "other"
             end
      o = (@facts["stat"] || {})[path] || {}
      mode = o["mode"] ? o["mode"].to_i(8) : (type == "directory" ? 0o755 : 0o644)
      { path: path, type: type, uid: (o["uid"] || 0).to_s, gid: (o["gid"] || 0).to_s,
        mode: mode, size: st.size.to_s, mtime: (o["mtime"] || st.mtime.to_i).to_s }
    rescue Errno::ENOENT
      nil
    end

    # A starting point that is a symlink is walked through its link INSIDE the fixture (find -H,
    # OpenSCAP's FTS_COMFOLLOW); paths are reported under the name asked for.
    def find(dir, max_depth:, min_depth: 0, type: nil, same_fs: false, follow: false)
      seen = {}
      walk = File.symlink?(real(dir)) ? canonical(dir) : dir
      return [] if walk.nil?

      @roots.each do |root|
        base = File.join(root, walk)
        next unless File.directory?(base)

        Find.find(base) do |f|
          at = f.delete_prefix(root)
          at = "/" if at.empty?
          rel = walk == dir ? at : dir.chomp("/") + at.delete_prefix(walk.chomp("/"))
          depth = rel == dir ? 0 : rel.delete_prefix(dir.chomp("/")).count("/")
          Find.prune if max_depth.to_i >= 0 && depth > max_depth.to_i
          next if depth < min_depth || seen.key?(rel)

          r = rec(at)
          next if r.nil? || (type == "d" && r[:type] != "directory")

          seen[rel] = r.merge(path: rel)
        end
      end
      seen.values
    end

    def find_many(dirs, **opts) = dirs.uniq.to_h { |d| [d, find(d, **opts)] }

    def stat(path) = rec(path)

    def stat_follow(path)
      t = canonical(path)
      t ? rec(t) : nil
    end

    # Read through symlinks WITHIN the fixture's layers. File.read on the host would resolve a
    # relative link against whichever layer holds it, and read the parent's target instead of
    # the child's overlay.
    def read(path)
      t = canonical(path) or return nil
      f = real(t)
      File.file?(f) && !File.symlink?(f) ? File.read(f) : nil
    end

    # Resolve a symlink INSIDE the fixture: absolute targets are fixture paths, never the host's.
    def canonical(path, depth = 0)
      return (@facts["canonical"] || {})[path] if (@facts["canonical"] || {}).key?(path)
      return nil if depth > 40

      f = real(path)
      return path if File.exist?(f) && !File.symlink?(f)
      return nil unless File.symlink?(f)

      t = File.readlink(f)
      t = File.expand_path(t, File.dirname(path)) unless t.start_with?("/")
      canonical(t, depth + 1)
    end

    def acl?(path) = (@facts["acl"] || []).include?(path)

    # facts.json "probe_failure": ["rpms", ...] makes that host call raise as a failed guest
    # command does in InspecHost, so the suite can show an unrunnable probe is an error.
    def fail_if_broken(name)
      raise EvalError, "fixture: #{name} command failed" if (@facts["probe_failure"] || []).include?(name)
    end

    def rpms
      fail_if_broken("rpms")
      (@facts["rpms"] || []).map { |r| r.transform_keys(&:to_sym) }
    end

    def debs
      fail_if_broken("debs")
      (@facts["debs"] || []).map { |r| r.transform_keys(&:to_sym) }
    end
    def sysctls = @facts["sysctl"] || {}

    def mounts
      (@facts["mounts"] || []).map { |m| m.transform_keys(&:to_sym) }
    end

    def units = (@facts["units"] || {}).keys
    def unit_property(u, p) = ((@facts["units"] || {})[u] || {})[p]
    def unit_dependencies(u) = ((@facts["units"] || {})[u] || {})["_deps"] || []
    def uname = (@facts["uname"] || {}).transform_keys(&:to_sym)
    def environment = @facts["env"] || {}

    def now = (@facts["now"] || Time.now.to_i).to_s
    def selinux_context(path) = (@facts["selinux"] || {})[path]

    def rpm_verify(names, nodigest:, noghost:)
      (@facts["rpm_verify"] || []).map { |r| r.transform_keys(&:to_sym) }
                                  .select { |r| names.nil? || names.include?(r[:name]) }
    end

    def hash(path, algo)
      require "digest"
      f = real(path)
      return nil unless File.file?(f)

      { "sha256" => Digest::SHA256, "sha1" => Digest::SHA1, "sha512" => Digest::SHA512, "md5" => Digest::MD5 }
        .fetch(algo).file(f).hexdigest
    end

    def interfaces
      (@facts["interfaces"] || []).map { |i| i.transform_keys(&:to_sym) }
    end

    # The socket tables are the fixture's own root/proc/net/* -- real kernel text -- and the
    # owners come from facts.json "socket_owners": { inode => {pid, program_name, user_id} }.
    def inet_sockets
      fail_if_broken("inet")
      tables = InetSockets::TABLES.keys.to_h { |t| [t, read("/proc/net/#{t}")] }.compact
      owners = (@facts["socket_owners"] || {}).transform_values { |o| o.transform_keys(&:to_sym) }
      InetSockets.parse(tables, owners)
    end
  end
end
