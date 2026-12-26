# frozen_string_literal: true
#
# OVAL 5 evaluator for CINC.
#
# stigvalidated generates one CINC control per rule the StigForge role applies. Each control
# evaluates that rule's OVAL check, extracted from the pinned SSG datastream, against
# the guest. Each generated control passes its data to this evaluator. Committed fixtures
# exercise each primitive, and build scans compare results with OpenSCAP rule by rule.
#
# What it refuses to do is the point: an OVAL construct it does not implement raises
# Unsupported, and the control reports an error -- never a pass. Silence is not coverage.
#
# Reference: OVAL Language 5.11.2 specification, sections on definition/criteria evaluation,
# test evaluation (check_existence, check, state_operator), entity comparison, variables.

require "json"

module OvalEval
  class Unsupported < StandardError; end
  class EvalError < StandardError; end

  RESULTS = %i[true false error unknown not_evaluated not_applicable].freeze

  # Where a scan's time goes. Off unless $OVAL_TIMING names a file; then each
  # measured step appends one JSON line {phase, label, seconds, n} to it. Phases nest: `collect`
  # (one OVAL object) includes its `find.guest` (the guest-side walk, SSH transfer included) and
  # `find.parse` (parsing that walk on this host) and its `filters`; `states` is a test's per-item
  # state matching. The timing report sums these observations without changing the result.
  module Timing
    module_function

    def measure(phase, label)
      path = ENV["OVAL_TIMING"].to_s
      return yield if path.empty?

      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      out = yield
      n = out.respond_to?(:items) ? out.items.size : (out.respond_to?(:size) && !out.is_a?(String) ? out.size : nil)
      File.open(path, "a") do |f|
        f.puts(JSON.generate({ phase: phase, label: label.to_s,
                               seconds: (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0).round(6), n: n }))
      end
      out
    end
  end

  # ---------------------------------------------------------------- result algebra (5.11 D.1)
  module Algebra
    module_function

    def counts(results)
      c = Hash.new(0)
      results.each { |r| c[r] += 1 }
      c
    end

    def combine(op, results)
      c = counts(results)
      live = results.size - c[:not_applicable]
      return :not_applicable if results.empty? || live.zero?

      t, f, e, u, n = c[:true], c[:false], c[:error], c[:unknown], c[:not_evaluated]
      case op
      when "AND"
        return :true if t == live
        return :false if f.positive?
        return :error if e.positive?
        return :unknown if u.positive?

        :not_evaluated
      when "OR"
        return :true if t.positive?
        return :false if f == live
        return :error if e.positive?
        return :unknown if u.positive?

        :not_evaluated
      when "ONE"
        return :true if t == 1 && f == live - 1
        return :false if t >= 2 || f == live
        return :error if e.positive?
        return :unknown if u.positive?
        return :not_evaluated if n.positive?

        :false
      when "XOR"
        return (t.odd? ? :true : :false) if t + f == live
        return :error if e.positive?
        return :unknown if u.positive?

        :not_evaluated
      else
        raise Unsupported, "criteria operator #{op}"
      end
    end

    def negate(result, neg)
      return result unless neg

      { true: :false, false: :true }.fetch(result, result)
    end

    # check attribute over per-item results (5.11 D.2)
    def check(attr, results)
      c = counts(results)
      t, f = c[:true], c[:false]
      e, u, n = c[:error], c[:unknown], c[:not_evaluated]
      total = results.size - c[:not_applicable]
      return :true if total.zero? # every item N/A, or none: existence already decided it
      case attr
      when "all"
        return :true if t == total
        return :false if f.positive?
      when "at least one"
        return :true if t.positive?
        return :false if f == total
      when "none satisfy", "none exist"
        return :true if f == total
        return :false if t.positive?
      when "only one"
        return :true if t == 1 && f == total - 1
        return :false if t >= 2 || f == total
      else
        raise Unsupported, "check=#{attr}"
      end
      return :error if e.positive?
      return :unknown if u.positive?
      return :not_evaluated if n.positive?

      :false
    end

    # check_existence over the number of collected items (5.11 D.3)
    def existence(attr, count)
      case attr || "at_least_one_exists"
      when "all_exist", "at_least_one_exists" then count >= 1
      when "any_exist" then true
      when "none_exist" then count.zero?
      when "only_one_exists" then count == 1
      else raise Unsupported, "check_existence=#{attr}"
      end
    end
  end

  # ---------------------------------------------------------------- entity comparison (5.11 D.4)
  module Compare
    module_function

    def evr_split(s)
      s = s.to_s
      epoch = "0"
      if (i = s.index(":"))
        epoch = s[0...i]
        s = s[(i + 1)..]
      end
      ver, rel = s.split("-", 2)
      [epoch, ver.to_s, rel.to_s]
    end

    # rpmvercmp -- the comparison rpm itself uses for version and release segments.
    def rpmvercmp(a, b)
      return 0 if a == b

      xs = a.scan(/~|\^|[A-Za-z]+|\d+/)
      ys = b.scan(/~|\^|[A-Za-z]+|\d+/)
      loop do
        x, y = xs.shift, ys.shift
        return 0 if x.nil? && y.nil?
        if x == "~" || y == "~"
          return -1 if x == "~" && y != "~"
          return 1 if y == "~" && x != "~"

          next
        end
        if x == "^" || y == "^"
          return -1 if x.nil?
          return 1 if y.nil?
          return 1 if x == "^" && y != "^"
          return -1 if y == "^" && x != "^"

          next
        end
        return -1 if x.nil?
        return 1 if y.nil?

        xd, yd = x.match?(/\A\d/), y.match?(/\A\d/)
        return 1 if xd && !yd
        return -1 if !xd && yd

        r = if xd
              xs0, ys0 = x.sub(/\A0+/, ""), y.sub(/\A0+/, "")
              (xs0.length <=> ys0.length).nonzero? || (xs0 <=> ys0)
            else
              x <=> y
            end
        return r unless r.zero?
      end
    end

    def evr_cmp(a, b)
      ea, va, ra = evr_split(a)
      eb, vb, rb = evr_split(b)
      r = ea.to_i <=> eb.to_i
      r = rpmvercmp(va, vb) if r.zero?
      r = rpmvercmp(ra, rb) if r.zero? && !(ra.empty? || rb.empty?)
      r
    end

    # dpkg's version comparison (epoch:upstream-revision; verrevcmp per part), as
    # dpkg --compare-versions does it: ~ sorts before everything, even the end of the part.
    def deb_evr_cmp(a, b)
      ea, ua, ra = deb_split(a)
      eb, ub, rb = deb_split(b)
      (ea <=> eb).nonzero? || verrevcmp(ua, ub).nonzero? || verrevcmp(ra, rb)
    end

    def deb_split(s)
      s = s.to_s
      e = 0
      if (i = s.index(":"))
        e = s[0...i].to_i
        s = s[(i + 1)..]
      end
      j = s.rindex("-")
      j ? [e, s[0...j], s[(j + 1)..]] : [e, s, ""]
    end

    def deb_order(c)
      return 0 if c.nil?
      return -1 if c == "~"
      return c.ord if c.match?(/[A-Za-z]/)

      c.ord + 256
    end

    def verrevcmp(a, b)
      i = j = 0
      while i < a.length || j < b.length
        first_diff = 0
        while (i < a.length && a[i] !~ /\d/) || (j < b.length && b[j] !~ /\d/)
          ac = i < a.length && a[i] !~ /\d/ ? a[i] : nil
          bc = j < b.length && b[j] !~ /\d/ ? b[j] : nil
          d = deb_order(ac) - deb_order(bc)
          return d <=> 0 unless d.zero?

          i += 1 if ac
          j += 1 if bc
        end
        i += 1 while i < a.length && a[i] == "0"
        j += 1 while j < b.length && b[j] == "0"
        while i < a.length && a[i] =~ /\d/ && j < b.length && b[j] =~ /\d/
          first_diff = a[i].ord - b[j].ord if first_diff.zero?
          i += 1
          j += 1
        end
        return 1 if i < a.length && a[i] =~ /\d/
        return -1 if j < b.length && b[j] =~ /\d/
        return first_diff <=> 0 unless first_diff.zero?
      end
      0
    end

    def version_cmp(a, b)
      xs = a.to_s.split(/[^0-9A-Za-z]+/)
      ys = b.to_s.split(/[^0-9A-Za-z]+/)
      [xs.size, ys.size].max.times do |i|
        x, y = xs[i].to_s, ys[i].to_s
        r = x.match?(/\A\d+\z/) && y.match?(/\A\d+\z/) ? x.to_i <=> y.to_i : x <=> y
        return r unless r.zero?
      end
      0
    end

    def to_bool(v)
      case v.to_s.strip.downcase
      when "true", "1" then true
      when "false", "0" then false
      else raise EvalError, "not a boolean: #{v.inspect}"
      end
    end

    def int(v)
      s = v.to_s.strip
      raise EvalError, "not an int: #{v.inspect}" unless s.match?(/\A[+-]?(0x\h+|\d+)\z/i)

      Integer(s, s.downcase.include?("0x") ? 16 : 10)
    end

    def float(v)
      Float(v.to_s.strip)
    rescue ArgumentError
      raise EvalError, "not a float: #{v.inspect}"
    end

    # true/false for one actual value against one expected value.
    def compare(actual, op, expected, datatype)
      op ||= "equals"
      datatype ||= "string"
      return Regex.match?(expected, actual.to_s) if op == "pattern match"

      case datatype
      when "string"
        a, e = actual.to_s, expected.to_s
        case op
        when "equals" then a == e
        when "not equal" then a != e
        when "case insensitive equals" then a.casecmp?(e)
        when "case insensitive not equal" then !a.casecmp?(e)
        else raise Unsupported, "string #{op}"
        end
      when "int"
        a, e = int(actual), int(expected)
        ord(op, a <=> e, a, e)
      when "float"
        a, e = float(actual), float(expected)
        ord(op, a <=> e, a, e)
      when "boolean"
        a, e = to_bool(actual), to_bool(expected)
        case op
        when "equals" then a == e
        when "not equal" then a != e
        else raise Unsupported, "boolean #{op}"
        end
      when "evr_string"
        ord(op, evr_cmp(actual, expected))
      when "debian_evr_string"
        ord(op, deb_evr_cmp(actual, expected))
      when "version"
        ord(op, version_cmp(actual, expected))
      else
        raise Unsupported, "datatype #{datatype}"
      end
    end

    def ord(op, cmp, a = nil, e = nil)
      case op
      when "equals" then cmp.zero?
      when "not equal" then !cmp.zero?
      when "greater than" then cmp.positive?
      when "less than" then cmp.negative?
      when "greater than or equal" then cmp >= 0
      when "less than or equal" then cmp <= 0
      when "bitwise and"
        raise Unsupported, "bitwise and on non-int" if a.nil?

        (a & e) == e
      when "bitwise or"
        raise Unsupported, "bitwise or on non-int" if a.nil?

        (a | e) == a
      else raise Unsupported, "operation #{op}"
      end
    end

    # entity_check / var_check (5.11 D.5): combine per-value booleans.
    def combine_check(attr, bools)
      attr ||= "all"
      case attr
      when "all" then !bools.empty? && bools.all?
      when "at least one" then bools.any?
      when "none satisfy", "none exist" then bools.none?
      when "only one" then bools.count(true) == 1
      else raise Unsupported, "check #{attr}"
      end
    end
  end

  # ---------------------------------------------------------------- regex (Perl -> Onigmo)
  module Regex
    module_function

    # OVAL patterns are Perl-compatible. Onigmo agrees on nearly everything SSG uses; the
    # known disagreements are translated here and nowhere else. Audited 2026-09-24 across all
    # 62 role profiles: of the 29 escapes SSG uses, only \h and \N differ; no lookbehind,
    # possessive or \Q..\E appears. A new escape in a future SSG must be checked here. \h in Perl is horizontal
    # whitespace; in Ruby it is a hex digit -- silently wrong if left alone.
    def translate(pat, multiline: false)
      out = +""
      i = 0
      in_class = false
      ml = multiline
      while i < pat.length
        c = pat[i]
        if c == "\\" && i + 1 < pat.length
          n = pat[i + 1]
          out << case n
                 when "h" then in_class ? " \\t" : "[ \\t]"
                 when "H" then in_class ? (raise Unsupported, "\\H inside a class") : "[^ \\t]"
                 when "v" then in_class ? "\\n\\x0B\\f\\r" : "[\\n\\x0B\\f\\r]"
                 when "Z" then in_class ? "Z" : "(?=\\n?\\z)"
                 # PCRE \N = any char but newline. Onigmo ACCEPTS \N and means something
                 # else: the pattern silently matched nothing (pam_faillock, 68 uses).
                 when "N" then in_class ? (raise Unsupported, "\\N inside a class") : "[^\\n]"
                 else "\\#{n}"
                 end
          i += 2
          next
        end
        if in_class
          if c == "[" && pat[i + 1] == ":" && (close = pat.index(":]", i + 2))
            out << pat[i..(close + 1)] # POSIX class, e.g. [:space:] -- same in both
            i = close + 2
          elsif c == "["
            out << "\\[" # Perl: a literal. Onigmo: a nested class.
            i += 1
          elsif c == "&" && pat[i + 1] == "&"
            out << "&\\&" # Perl: two literal &. Onigmo: class intersection.
            i += 2
          elsif c == "]"
            out << "]"
            in_class = false
            i += 1
          else
            out << c
            i += 1
          end
          next
        end
        # Perl inline flags. Perl s (dot matches newline) is Onigmo m; Perl m (^/$ at line
        # boundaries) has no Onigmo flag -- it switches how ^ and $ are translated below;
        # i and x mean the same. Onigmo rejects (?s) outright (rsyslog *_rainer, 46 uses).
        if c == "(" && pat[i + 1] == "?" && (fm = pat[i..].match(/\A\(\?([imsx]*)(?:-([imsx]*))?([:)])/)) &&
           !(fm[1].empty? && fm[2].nil?)
          on = fm[1].to_s
          off = fm[2].to_s
          ml = true if on.include?("m")
          ml = false if off.include?("m")
          map = ->(f) { f.delete("m").tr("s", "m") }
          flags = map.(on) + (map.(off).empty? ? "" : "-#{map.(off)}")
          out << if fm[3] == ":"
                   "(?#{flags}:"
                 else
                   flags.empty? ? "" : "(?#{flags})"
                 end
          i += fm[0].length
          next
        end
        if c == "["
          out << "["
          i += 1
          if pat[i] == "^"
            out << "^"
            i += 1
          end
          if pat[i] == "]" # a ] first in a class is a literal in Perl
            out << "\\]"
            i += 1
          end
          in_class = true
          next
        end
        if !ml && c == "^"
          out << "\\A"
        elsif !ml && c == "$"
          out << "(?=\\n?\\z)"
        else
          out << c
        end
        i += 1
      end
      out
    end

    # multiline: Perl /m -- ^ and $ at line boundaries (Ruby's native behaviour). OVAL
    # defaults it ON for textfilecontent54 and OFF for every other pattern match.
    # singleline: Perl /s -- dot matches newline (Ruby's /m).
    def compile(pat, multiline: false, singleline: false)
      @cache ||= {}
      @cache[[pat, multiline, singleline]] ||=
        Regexp.new(translate(pat, multiline: multiline), singleline ? Regexp::MULTILINE : 0)
    rescue RegexpError => e
      raise EvalError, "pattern does not compile: #{pat.inspect}: #{e.message}"
    end

    def match?(pat, str)
      compile(pat).match?(str)
    end
  end

  # ---------------------------------------------------------------- node helpers
  # The generator writes bundle nodes as [tag, {attrs}, text, [children]].
  module Node
    module_function

    def tag(n)

      n[0]

    end
    def attrs(n)
      n[1]
    end
    def text(n)
      n[2]
    end
    def kids(n)
      n[3]
    end
    def kid(n, t)
      n[3].find { |k| k[0] == t }
    end
    def kids_named(n, t)
      n[3].select { |k| k[0] == t }
    end
    def nil?(n)
      n[1]["nil"] == "true"
    end
  end

  # One collected OVAL item: a Hash of field name => Array of String values (OVAL item
  # fields may repeat, e.g. subexpression, mount_options).
  Item = Struct.new(:fields) do
    def [](k)
      v = fields[k]
      v.respond_to?(:call) ? (fields[k] = Array(v.call).map(&:to_s)) : v
    end
    def key
      fields.reject { |_, v| v.respond_to?(:call) }.sort
            .map { |k, v| "#{k}=#{v.join("\u0001")}" }.join("\u0002")
    end
  end

  def self.item(**h)
    Item.new(h.transform_keys(&:to_s).transform_values { |v| v.respond_to?(:call) ? v : Array(v).map(&:to_s) })
  end

  Collected = Struct.new(:items, :status, :message)

  # ---------------------------------------------------------------- engine
  class Engine
    include Node

    attr_reader :trace

    # components: { href => { oval_id => node } }; host: a Host adapter.
    def initialize(components, host)
      @c = components
      @host = host
      @memo_def = {}
      @memo_obj = {}
      @memo_var = {}
      @trace = []
    end

    def node(href, id)
      @c.fetch(href) { raise EvalError, "component #{href} not in bundle" }
        .fetch(id) { raise EvalError, "#{id} not in #{href}" }
    end

    # -- definitions and criteria
    # Definitions are memoised across rules; the errors raised while evaluating one are kept
    # with it and re-surfaced on every reuse, so each rule's failure names its own cause.
    def definition(href, id)
      key = [href, id]
      @errors ||= []
      @def_errors ||= {}
      if @memo_def.key?(key)
        @errors.concat(@def_errors[key])
        return @memo_def[key]
      end
      start = @errors.size
      d = node(href, id)
      crit = kid(d, "criteria")
      r = crit ? criteria(href, crit) : :unknown
      @def_errors[key] = @errors[start..] || []
      @memo_def[key] = r
    end

    def criteria(href, n)
      results = kids(n).map do |k|
        neg = attrs(k)["negate"] == "true"
        r = case tag(k)
            when "criteria" then criteria(href, k)
            when "criterion" then test(href, attrs(k)["test_ref"])
            when "extend_definition" then definition(href, attrs(k)["definition_ref"])
            else raise Unsupported, "criteria child #{tag(k)}"
            end
        Algebra.negate(r, neg && tag(k) != "criteria")
      end
      r = Algebra.combine(attrs(n)["operator"] || "AND", results)
      Algebra.negate(r, attrs(n)["negate"] == "true")
    end

    # -- tests
    def test(href, id)
      t = node(href, id)
      obj_ref = attrs(kid(t, "object"))["object_ref"]
      col = collect(href, obj_ref)
      r = test_result(href, t, col)
      @trace << [id, r, col.items.size, col.message].compact if ENV["OVAL_TRACE"]
      r
    rescue Unsupported
      raise
    rescue EvalError => e
      @trace << [id, :error, e.message]
      (@errors ||= []) << "#{id}: #{e.message}"
      :error
    end

    def errors
      @errors || []
    end

    def test_result(href, t, col)
      if col.status == :error
        (@errors ||= []) << "#{attrs(t)["id"]}: #{col.message}"
        return :error
      end

      a = attrs(t)
      count = col.items.size
      # all_exist means EVERY value the object names yields an item. Existence is judged here on
      # the item count alone, which is only equivalent for a single value, so a multi-valued
      # entity cannot be decided: refuse rather than read "one of two exists" as a pass.
      if a["check_existence"] == "all_exist" && multi_valued_object?(href, attrs(kid(t, "object"))["object_ref"])
        raise Unsupported, "check_existence=all_exist over an object with several values (#{attrs(t)["id"]})"
      end
      exist_ok = Algebra.existence(a["check_existence"], count)
      return :false unless exist_ok

      states = kids_named(t, "state").map { |s| attrs(s)["state_ref"] }
      return :true if states.empty? || count.zero?
      # none_exist passed with zero items above; with items it already returned false.
      op = a["state_operator"] || "AND"
      per_item = Timing.measure("states", a["id"]) do
        col.items.map do |it|
          Algebra.combine(op, states.map { |sid| state_match(href, sid, it) })
        end
      end
      Algebra.check(a["check"] || "all", per_item)
    end

    def multi_valued_object?(href, obj_ref)
      o = node(href, obj_ref)
      kids(o).any? do |e|
        r = attrs(e)["var_ref"]
        r && (attrs(e)["operation"] || "equals") == "equals" && variable(href, r).size > 1
      end
    end

    # -- states
    def state_match(href, sid, item)
      st = node(href, sid)
      op = attrs(st)["operator"] || "AND"
      results = kids(st).map { |ent| entity_vs_item(href, ent, item) }
      Algebra.combine(op, results)
    end

    def entity_vs_item(href, ent, item)
      a = attrs(ent)
      field = tag(ent)
      # An item without the field cannot satisfy the entity. If OpenSCAP disagrees on a rule
      # because of this, the per-rule agreement gate says so.
      actual = item[field] || []
      expected = expected_values(href, ent)
      # A var_ref with no value cannot be compared with: OVAL 5.11 makes the entity an error. Read as "nothing
      # matched" it was false, and true under negate or none_satisfy (review 2026-12-02).
      raise EvalError, "var_ref #{a["var_ref"]} has no value" if a["var_ref"] && expected.empty?
      op = a["operation"] || "equals"
      dt = a["datatype"] || "string"
      return :false if actual.empty? # the item has no such field value: cannot satisfy it
      per_actual = actual.map do |av|
        per_exp = expected.map { |ev| Compare.compare(av, op, ev, dt) }
        Compare.combine_check(a["var_check"] || "all", per_exp)
      end
      Compare.combine_check(a["entity_check"] || "all", per_actual) ? :true : :false
    rescue EvalError => e
      @trace << [field, :error, e.message]
      (@errors ||= []) << "state entity #{field}: #{e.message}"
      :error
    end

    def expected_values(href, ent)
      a = attrs(ent)
      return variable(href, a["var_ref"]) if a["var_ref"]

      [text(ent).to_s]
    end

    # -- objects
    def collect(href, id)
      @memo_obj[[href, id]] ||= Timing.measure("collect", id) do
        o = node(href, id)
        if (set = kid(o, "set"))
          Collected.new(set_items(href, set), :complete, nil)
        else
          items = Probes.collect(self, href, o, @host)
          filters = kids_named(o, "filter")
          Collected.new(filters.empty? ? items : Timing.measure("filters", id) { apply_filters(href, items, filters) },
                        :complete, nil)
        end
      rescue EvalError => e
        Collected.new([], :error, "object #{id}: #{e.message}")
      end
    end

    def apply_filters(href, items, filters)
      filters.reduce(items) do |acc, f|
        sid = text(f)
        keep = (attrs(f)["action"] || "exclude") == "include"
        acc.select do |it|
          r = keep ? state_match(href, sid, it) : exclude_filter_match(href, sid, it)
          # A filter that could not decide must not silently drop (include) or keep (exclude)
          # the item: that turns an evaluator error into a verdict. The object errors instead.
          raise EvalError, "filter state #{sid} evaluated #{r}: #{errors.last}" if %i[error unknown].include?(r)

          (r == :true) == keep
        end
      end
    end

    # An EXCLUDE filter whose state compares with a group's gid looked up by name, when that group does not exist on
    # the host (2026-12-13: Ubuntu 24.04 file_groupowner_var_log on an unhardened image with no syslog group; OpenSCAP
    # fail, this evaluator error). The item cannot be "owned by a group that does not exist", so it is not excluded:
    # it stays collected and the test judges it (none_exist then fails), which is what OpenSCAP does. OpenSCAP sends a
    # filter state to the probe without values for such an entity (oval_sexp.c oval_state_to_sexp ignores
    # oval_varref_elm_to_sexp's "Referenced variable has no values"), the probe compares it as ERROR (probe/entcmp.c
    # probe_entste_cmp: valcnt == 0), and drops an item only on TRUE (probe-api.c probe_item_filtered).
    # Kept narrow on purpose: only a group-name -> gid lookup (group_gid_lookup?) that read the group files and found
    # no such line, or a user-name -> uid lookup (user_uid_lookup?) that read /etc/passwd and found no such user. Every other var_ref with no value (any other variable, an include filter, a test state), a lookup
    # that could not be read (it raises) and any other entity error stay :error (review 2026-12-02).
    def exclude_filter_match(href, sid, item)
      st = node(href, sid)
      results = kids(st).map do |ent|
        r = attrs(ent)["var_ref"]
        r && absent_name_lookup?(href, r) ? :group_absent : entity_vs_item(href, ent, item)
      end
      op = attrs(st)["operator"] || "AND"
      return Algebra.combine(op, results) unless results.include?(:group_absent)

      r = Algebra.combine(op, results.map { |x| x == :group_absent ? :error : x })
      return r unless r == :error && results.none? { |x| %i[error unknown].include?(x) }

      @trace << [sid, :kept, "exclude filter: the looked-up group does not exist, item kept"] if ENV["OVAL_TRACE"]
      :false
    end

    # The two lookups an exclude filter may find empty (see exclude_filter_match): a group's gid from the group files, or
    # (2026-12-14, Ubuntu 24.04 file_owner_var_log_cloud_init: no syslog user on the unhardened image, OpenSCAP pass,
    # this evaluator error) a user's uid from /etc/passwd. The passwd lookup counts as absent only when /etc/passwd was
    # readable: an unreadable file is an error, not "no such user".
    def absent_name_lookup?(href, var_id)
      return variable(href, var_id).empty? if group_gid_lookup?(href, var_id)

      user_uid_lookup?(href, var_id) && !@host.read("/etc/passwd").nil? && variable(href, var_id).empty?
    end

    # A local_variable that is exactly one object_component (user_id) over a password_object naming one user literally
    # (username equals, no var_ref, no filter): the uid of a named user.
    def user_uid_lookup?(href, var_id)
      v = node(href, var_id)
      return false unless tag(v) == "local_variable" && kids(v).size == 1

      c = kids(v).first
      return false unless tag(c) == "object_component" && attrs(c)["item_field"] == "user_id"

      o = node(href, attrs(c)["object_ref"])
      return false unless tag(o) == "password_object" && kids_named(o, "filter").empty?

      ents = kids(o).reject { |k| tag(k) == "notes" }
      ents.size == 1 && tag(ents.first) == "username" && attrs(ents.first)["var_ref"].nil? &&
        (attrs(ents.first)["operation"] || "equals") == "equals" && !text(ents.first).to_s.empty?
    end

    GROUP_FILES = %w[/etc/group /usr/lib/group].freeze
    GROUP_GID_PATTERN = /\A\^[A-Za-z0-9_.-]+:\\w\+:\(\\w\+\):/

    # A local_variable that is exactly one object_component (subexpression) over a textfilecontent54_object, or a
    # plain UNION set of them, reading "^<name>:\w+:(\w+):" from /etc/group or /usr/lib/group: the gid of a named group.
    def group_gid_lookup?(href, var_id)
      v = node(href, var_id)
      return false unless tag(v) == "local_variable" && kids(v).size == 1

      c = kids(v).first
      tag(c) == "object_component" && attrs(c)["item_field"] == "subexpression" && group_file_object?(href, attrs(c)["object_ref"])
    end

    def group_file_object?(href, oid)
      o = node(href, oid)
      if (set = kid(o, "set"))
        refs = kids_named(set, "object_reference").map { |x| text(x) }
        return false if refs.empty? || kids_named(set, "set").any? || kids_named(set, "filter").any?
        return false unless (attrs(set)["set_operator"] || "UNION") == "UNION"

        return refs.all? { |x| group_file_object?(href, x) }
      end
      return false unless tag(o) == "textfilecontent54_object" && kids_named(o, "filter").empty?

      fp = kid(o, "filepath")
      pat = kid(o, "pattern")
      !fp.nil? && attrs(fp)["var_ref"].nil? && GROUP_FILES.include?(text(fp).to_s) &&
        !pat.nil? && attrs(pat)["var_ref"].nil? && text(pat).to_s.match?(GROUP_GID_PATTERN)
    end

    def set_items(href, set)
      subsets = kids_named(set, "set")
      refs = kids_named(set, "object_reference").map { |r| text(r) }
      groups = if subsets.any?
                 subsets.map { |s| set_items(href, s) }
               else
                 refs.map do |r|
                   c = collect(href, r)
                   raise EvalError, "set member #{r}: #{c.message}" if c.status == :error

                   c.items
                 end
               end
      groups = groups.map { |g| apply_filters(href, g, kids_named(set, "filter")) }
      op = attrs(set)["set_operator"] || "UNION"
      uniq = ->(xs) { xs.uniq(&:key) }
      case op
      when "UNION" then uniq.(groups.flatten)
      when "INTERSECTION"
        keys = groups.drop(1).map { |g| g.map(&:key) }
        uniq.(groups.first.select { |it| keys.all? { |ks| ks.include?(it.key) } })
      when "COMPLEMENT"
        raise EvalError, "COMPLEMENT needs exactly two members" unless groups.size == 2

        drop = groups[1].map(&:key)
        uniq.(groups[0].reject { |it| drop.include?(it.key) })
      else raise Unsupported, "set_operator #{op}"
      end
    end

    # Values an object entity asks for. A literal gives one value; a var_ref gives the
    # variable's values -- collection is then the union over them (OpenSCAP's behaviour).
    def entity_values(href, ent)
      return nil if ent.nil?

      a = attrs(ent)
      vals = a["var_ref"] ? variable(href, a["var_ref"]) : [text(ent).to_s]
      [vals, a["operation"] || "equals", a["datatype"] || "string", a["nil"] == "true"]
    end

    # -- variables
    def variable(href, id)
      @memo_var[[href, id]] ||= begin
        v = node(href, id)
        case tag(v)
        when "constant_variable", "external_variable"
          vals = kids_named(v, "value").map { |x| text(x).to_s }
          raise EvalError, "#{id}: external variable unresolved" if tag(v) == "external_variable" && attrs(v)["_resolved"] != "profile"

          vals
        when "local_variable"
          comp = kids(v).first or raise EvalError, "#{id}: empty local_variable"
          component(href, comp)
        else raise Unsupported, "variable #{tag(v)}"
        end
      end
    end

    def component(href, c)
      a = attrs(c)
      case tag(c)
      when "literal_component" then [text(c).to_s]
      when "variable_component" then variable(href, a["var_ref"])
      when "object_component"
        col = collect(href, a["object_ref"])
        raise EvalError, "object_component #{a["object_ref"]}: #{col.message}" if col.status == :error
        raise Unsupported, "record_field" if a["record_field"]

        col.items.flat_map { |it| it[a["item_field"]] || [] }
      when "concat"
        kids(c).map { |k| component(href, k) }.reduce([""]) { |acc, vs| acc.product(vs).map(&:join) }
      when "arithmetic"
        op = a["arithmetic_operation"]
        raise Unsupported, "arithmetic_operation #{op}" unless %w[add multiply].include?(op)

        vals = kids(c).map { |k| component(href, k).map { |x| Compare.int(x) } }
        vals.reduce { |acc, vs| acc.product(vs).map { |x, y| op == "add" ? x + y : x * y } }.map(&:to_s)
      when "count"
        [kids(c).sum { |k| component(href, k).size }.to_s]
      when "unique"
        kids(c).flat_map { |k| component(href, k) }.uniq
      when "regex_capture"
        re = Regex.compile(a["pattern"])
        component(href, kids(c).first).map { |x| (m = re.match(x)) ? m[1].to_s : nil }.compact
      when "split"
        component(href, kids(c).first).flat_map { |x| x.split(a["delimiter"], -1) }
      when "substring"
        st = Compare.int(a["substring_start"]) - 1
        len = Compare.int(a["substring_length"])
        component(href, kids(c).first).map { |x| len.negative? ? x[st..].to_s : x[st, len].to_s }
      when "escape_regex"
        component(href, kids(c).first).map { |x| Regexp.escape(x).gsub("\\ ", " ") }
      when "glob_to_regex"
        component(href, kids(c).first).map { |x| glob_to_regex(x, a["glob_noescape"] == "true") }
      when "time_difference"
        # OVAL 5.11 TimeDifferenceFunctionType: one component -> current time minus it; two ->
        # first minus second. "Current time" is the GUEST's clock (host.now), never the CINC
        # runner's -- over SSH those are different machines. Only seconds_since_epoch is
        # implemented; any other format raises. The sign convention is exactly what the
        # per-rule OpenSCAP agreement check must confirm (dconf_db_up_to_date).
        f1 = a["format_1"] || "year_month_day"
        f2 = a["format_2"] || "year_month_day"
        parts = kids(c).map { |k| component(href, k) }
        to_s = lambda do |v, fmt|
          raise Unsupported, "time_difference format #{fmt}" unless fmt == "seconds_since_epoch"

          Compare.int(v.to_s.split(".").first)
        end
        if parts.size == 1
          now = Compare.int(@host.now)
          parts[0].map { |v| (now - to_s.(v, f2)).to_s }
        elsif parts.size == 2
          parts[0].product(parts[1]).map { |x, y| (to_s.(x, f1) - to_s.(y, f2)).to_s }
        else
          raise EvalError, "time_difference needs one or two components"
        end
      when "begin"
        ch = a["character"]
        component(href, kids(c).first).map { |x| x.start_with?(ch) ? x : ch + x }
      when "end"
        ch = a["character"]
        component(href, kids(c).first).map { |x| x.end_with?(ch) ? x : x + ch }
      else raise Unsupported, "local_variable component #{tag(c)}"
      end
    end

    def glob_to_regex(g, noescape)
      out = +"^"
      i = 0
      while i < g.length
        ch = g[i]
        if ch == "\\" && !noescape && i + 1 < g.length
          out << Regexp.escape(g[i + 1])
          i += 2
          next
        end
        out << case ch
               when "*" then "[^/]*"
               when "?" then "[^/]"
               when "[", "]" then ch
               else Regexp.escape(ch)
               end
        i += 1
      end
      out << "$"
    end
  end

  # ---------------------------------------------------------------- probes
  # One method per OVAL object type. Each returns Array<Item>. A type, entity or behaviour
  # not implemented raises Unsupported -- the control errors, it never passes.
  module Probes
    extend Node
    module_function

    FILE_TYPES = { "f" => "regular", "d" => "directory", "l" => "symbolic link",
                   "c" => "character special", "b" => "block special", "p" => "named pipe",
                   "s" => "socket" }.freeze

    def collect(eng, href, obj, host)
      t = Node.tag(obj)
      meth = "probe_#{t.sub(/_object\z/, "")}"
      raise Unsupported, "object type #{t}" unless respond_to?(meth)

      send(meth, eng, href, obj, host)
    end

    # entity match for collection: vals from literal or variable; op/datatype from the entity
    def ent_match?(spec, actual)
      vals, op, dt, _nil = spec
      vals.any? { |v| Compare.compare(actual, op, v, dt) }
    end

    def ent(eng, href, obj, name)
      eng.entity_values(href, Node.kid(obj, name))
    end

    # ---- file-like objects: filepath | path+filename, with behaviors
    # Where a path pattern's search starts. Anchored: the literal directory prefix. Unanchored:
    # the pattern may match anywhere, so the walk starts at / -- what OpenSCAP does -- with
    # only the kernel pseudo-filesystems (/proc, /sys) pruned by the host.
    def literal_prefix_dir(pattern)
      return "/" unless pattern.start_with?("^")

      lit = +""
      i = 1
      while i < pattern.length
        c = pattern[i]
        if c == "\\" && i + 1 < pattern.length && pattern[i + 1].match?(%r{[./\-_]})
          lit << pattern[i + 1]
          i += 2
          next
        end
        break if ".*+?[](){}|\\$^".include?(c)

        lit << c
        i += 1
      end
      dir = lit.include?("/") ? lit[0..lit.rindex("/")] : "/"
      dir = "/" if dir.empty?
      dir
    end

    # Returns [[path, filename_or_nil, stat], ...]
    def file_candidates(eng, href, obj, host, allow_nil_filename: false)
      beh = Node.kid(obj, "behaviors")
      battrs = beh ? Node.attrs(beh) : {}
      fp = ent(eng, href, obj, "filepath")
      if fp
        vals, op, = fp
        paths = if op == "equals"
                  vals
                elsif op == "pattern match"
                  vals.flat_map do |v|
                    host.find(literal_prefix_dir(v), max_depth: -1)
                        .map { |r| r[:path] }.select { |pth| Regex.match?(v, pth) }
                  end
                else raise Unsupported, "filepath operation #{op}"
                end
        # OpenSCAP splits a filepath into directory + name; "/etc/rsyslog.d/" has an empty name
        # and collects NOTHING (confirmed with --oval-results on RHEL 9.8, rsyslog_files_*).
        # A filepath never collects a DIRECTORY, nor a symlink to one: oval_fts opens the path
        # with FTS_COMFOLLOW and skips FTS_D when a filepath is given (oval_fts.c,
        # oval_fts_read_match_path). root_path_all_dirs depends on it -- its "not a directory"
        # object is a filepath over root's PATH entries, and OpenSCAP collected none of the seven
        # directories (Ubuntu 24.04 cis-l1, 2026-10-19); collecting them failed the rule.
        return paths.uniq.reject { |pth| pth.end_with?("/") }
                    .map { |pth| [File.dirname(pth), File.basename(pth), host.stat(pth), pth] }
                    .select { |c| c[2] && !dir_or_link_to_dir?(host, c[3], c[2]) }
      end

      pe = ent(eng, href, obj, "path") or raise EvalError, "object has neither filepath nor path"
      vals, op, = pe
      dirs = if op == "equals"
               # The same FTS_COMFOLLOW: a path that is a symlink to a directory IS that directory
               # (Ubuntu's /bin -> usr/bin; OpenSCAP reports it, by lstat, as a symbolic link item).
               vals.select { |d| (st = host.stat(d)) && dir_or_link_to_dir?(host, d, st) }
             elsif op == "pattern match"
               vals.flat_map do |v|
                 host.find(literal_prefix_dir(v), max_depth: -1, type: "d")
                     .map { |r| r[:path] }.select { |d| Regex.match?(v, d) }
               end
             else raise Unsupported, "path operation #{op}"
             end
      dirs = recurse_dirs(host, dirs.uniq, battrs)

      fe = Node.kid(obj, "filename")
      if fe.nil? || Node.attrs(fe)["nil"] == "true"
        raise Unsupported, "filename nil on this object type" unless allow_nil_filename

        return dirs.map { |d| [d, nil, host.stat(d), d] }
      end
      fspec = eng.entity_values(href, fe)
      # With a filename, OpenSCAP collects the FILES in each directory it walks -- not the
      # directories themselves (Ubuntu 24.04: the setgid journal machine-id dir is not an item
      # of file_permissions_system_journal; oscap passed where counting it failed).
      listings = host.find_many(dirs, max_depth: 1, min_depth: 1)
      dirs.flat_map do |d|
        listings.fetch(d)
            .reject { |r| r[:type] == "directory" }
            .select { |r| ent_match?(fspec, File.basename(r[:path])) }
            .map { |r| [d, File.basename(r[:path]), r, r[:path]] }
      end
    end

    def dir_or_link_to_dir?(host, path, st)
      return true if st[:type] == "directory"
      return false unless st[:type] == "symbolic link"

      (t = host.stat_follow(path)) && t[:type] == "directory"
    end

    def recurse_dirs(host, dirs, b)
      dir = b["recurse_direction"] || "none"
      return dirs if dir == "none"
      raise Unsupported, "recurse_direction #{dir}" unless dir == "down"

      rec = b["recurse"] || "symlinks and directories"
      raise Unsupported, "recurse #{rec}" unless %w[directories symlinks\ and\ directories].include?(rec)

      depth = (b["max_depth"] || "-1").to_i
      same_fs = (b["recurse_file_system"] || "all") != "all"
      # 'local' and 'defined' both keep to the starting filesystem for our purposes; a cloud
      # guest has no network mounts under the paths SSG walks. Stated, not assumed silently.
      dirs.flat_map do |d|
        [d] + host.find(d, max_depth: depth, min_depth: 1, type: "d", same_fs: same_fs,
                           follow: rec.start_with?("symlinks")).map { |r| r[:path] }
      end.uniq
    end

    def mode_fields(st)
      m = st[:mode]
      { "uread" => m & 0o400 != 0, "uwrite" => m & 0o200 != 0, "uexec" => m & 0o100 != 0,
        "gread" => m & 0o040 != 0, "gwrite" => m & 0o020 != 0, "gexec" => m & 0o010 != 0,
        "oread" => m & 0o004 != 0, "owrite" => m & 0o002 != 0, "oexec" => m & 0o001 != 0,
        "suid" => m & 0o4000 != 0, "sgid" => m & 0o2000 != 0, "sticky" => m & 0o1000 != 0 }
    end

    def probe_file(eng, href, obj, host)
      file_candidates(eng, href, obj, host, allow_nil_filename: true).map do |path, fname, st, full|
        h = { "filepath" => full, "path" => path, "type" => st[:type], "user_id" => st[:uid],
              "group_id" => st[:gid], "size" => st[:size], "m_time" => st[:mtime],
              "has_extended_acl" => -> { host.acl?(full) } }
        h["filename"] = fname if fname
        OvalEval.item(**h.merge(mode_fields(st)).transform_keys(&:to_sym))
      end
    end

    # Content probes read THROUGH symlinks, as OpenSCAP does (it opens the file). On a hardened
    # RHEL 9 guest /etc/pam.d/system-auth -> /etc/authselect/system-auth; skipping links failed
    # 14 PAM rules OpenSCAP passed. file_object still reports the link itself (lstat).
    def content_stat(host, full, st)
      st[:type] == "symbolic link" ? host.stat_follow(full) : st
    end

    def probe_textfilecontent54(eng, href, obj, host)
      beh = Node.kid(obj, "behaviors")
      b = beh ? Node.attrs(beh) : {}
      multiline = (b["multiline"] || "true") == "true"
      singleline = (b["singleline"] || "false") == "true"
      raise Unsupported, "textfilecontent54 ignore_case" if b["ignore_case"] == "true"

      pvals, pop, = ent(eng, href, obj, "pattern")
      raise Unsupported, "pattern operation #{pop}" unless pop == "pattern match"

      ispec = ent(eng, href, obj, "instance") or raise EvalError, "no instance entity"
      items = []
      file_candidates(eng, href, obj, host).each do |path, fname, st, full|
        st = content_stat(host, full, st)
        next unless st && st[:type] == "regular"

        body = host.read(full)
        next if body.nil?

        pvals.each do |pv|
          re = Regex.compile(pv, multiline: multiline, singleline: singleline)
          n = 0
          body.to_enum(:scan, re).map { Regexp.last_match }.each do |m|
            n += 1
            next unless ispec[0].any? { |iv| Compare.compare(n.to_s, ispec[1], iv, "int") }

            items << OvalEval.item(filepath: full, path: path, filename: fname, pattern: pv,
                                   instance: n, text: m[0], subexpression: m.captures.compact)
          end
        end
      end
      items
    end

    def probe_xmlfilecontent(eng, href, obj, host)
      require "rexml/document"
      xv, = ent(eng, href, obj, "xpath")
      file_candidates(eng, href, obj, host).flat_map do |path, fname, st, full|
        st = content_stat(host, full, st)
        body = st && st[:type] == "regular" ? host.read(full) : nil
        next [] if body.nil?

        doc = begin
          REXML::Document.new(body)
        rescue REXML::ParseException => e
          raise EvalError, "#{full}: #{e.message}"
        end
        # An xpath that matches nothing collects no item -- as OpenSCAP does (confirmed on RHEL
        # 9.8: firewalld_loopback_traffic_* fail there; an empty item made them pass here).
        xv.map do |x|
          vals = REXML::XPath.match(doc, x).map { |r| r.respond_to?(:value) ? r.value : r.to_s }
          vals.empty? ? nil : OvalEval.item(filepath: full, path: path, filename: fname, xpath: x, value_of: vals)
        end.compact
      end
    end

    def probe_symlink(eng, href, obj, host)
      vals, op, = ent(eng, href, obj, "filepath")
      raise Unsupported, "symlink filepath #{op}" unless op == "equals"

      vals.map do |pth|
        st = host.stat(pth)
        next nil unless st && st[:type] == "symbolic link"

        target = host.canonical(pth) or next nil
        OvalEval.item(filepath: pth, canonical_path: target)
      end.compact
    end

    def probe_rpminfo(eng, href, obj, host)
      raise Unsupported, "rpminfo behaviors" if Node.kid(obj, "behaviors")

      spec = ent(eng, href, obj, "name")
      host.rpms.select { |r| ent_match?(spec, r[:name]) }.map do |r|
        OvalEval.item(name: r[:name], arch: r[:arch], epoch: r[:epoch], release: r[:release],
                      version: r[:version], evr: "#{r[:epoch]}:#{r[:version]}-#{r[:release]}",
                      signature_keyid: r[:keyid])
      end
    end

    def probe_dpkginfo(eng, href, obj, host)
      spec = ent(eng, href, obj, "name")
      host.debs.select { |r| ent_match?(spec, r[:name]) }.map do |r|
        OvalEval.item(name: r[:name], arch: r[:arch], epoch: r[:epoch], release: r[:release],
                      version: r[:version], evr: r[:evr])
      end
    end

    def probe_sysctl(eng, href, obj, host)
      spec = ent(eng, href, obj, "name")
      host.sysctls.select { |k, _| ent_match?(spec, k) }.map { |k, v| OvalEval.item(name: k, value: v) }
    end

    def probe_partition(eng, href, obj, host)
      spec = ent(eng, href, obj, "mount_point")
      host.mounts.select { |m| ent_match?(spec, m[:mount_point]) }.map do |m|
        OvalEval.item(mount_point: m[:mount_point], device: m[:device], fs_type: m[:fs_type],
                      mount_options: m[:options])
      end
    end

    def probe_systemdunitproperty(eng, href, obj, host)
      uspec = ent(eng, href, obj, "unit")
      pspec = ent(eng, href, obj, "property")
      raise Unsupported, "property operation #{pspec[1]}" unless pspec[1] == "equals"

      host.units.select { |u| ent_match?(uspec, u) }.flat_map do |u|
        pspec[0].map do |prop|
          v = host.unit_property(u, prop)
          v.nil? ? nil : OvalEval.item(unit: u, property: prop, value: v)
        end.compact
      end
    end

    def probe_systemdunitdependency(eng, href, obj, host)
      uspec = ent(eng, href, obj, "unit")
      host.units.select { |u| ent_match?(uspec, u) }.map do |u|
        OvalEval.item(unit: u, dependency: host.unit_dependencies(u))
      end
    end

    def probe_variable(eng, href, obj, _host)
      vals, op, = ent(eng, href, obj, "var_ref")
      raise Unsupported, "variable_object var_ref #{op}" unless op == "equals"

      # A variable with no values collects no item: OpenSCAP reports the object "does not
      # exist" (confirmed on RHEL 9.8, account_password_selinux_faillock_dir with no dir=).
      vals.map do |vid|
        v = eng.variable(href, vid)
        v.empty? ? nil : OvalEval.item(var_ref: vid, value: v)
      end.compact
    end

    def probe_family(_eng, _href, _obj, _host)
      [OvalEval.item(family: "unix")]
    end

    # processor_type is uname(2)'s machine field, as OpenSCAP's uname_probe.c fills it on Linux --
    # never `uname -p`, which GNU coreutils reports as "unknown" on Debian. Reading -p made every
    # 64-bit Debian guest look 32-bit and dropped the arch=b64 audit requirements (a false pass).
    def probe_uname(_eng, _href, _obj, host)
      u = host.uname
      [OvalEval.item(machine_class: u[:m], node_name: u[:n], os_name: u[:s], os_release: u[:r],
                     os_version: u[:v], processor_type: u[:m])]
    end

    def probe_password(eng, href, obj, host)
      spec = ent(eng, href, obj, "username")
      (host.read("/etc/passwd") || "").each_line.map { |l| l.chomp.split(":", -1) }
        .select { |f| f.size >= 7 && ent_match?(spec, f[0]) }.map do |f|
          OvalEval.item(username: f[0], password: f[1], user_id: f[2], group_id: f[3], gcos: f[4],
                        home_dir: f[5], login_shell: f[6])
        end
    end

    def probe_shadow(eng, href, obj, host)
      spec = ent(eng, href, obj, "username")
      body = host.read("/etc/shadow") or raise EvalError, "/etc/shadow unreadable"
      body.each_line.map { |l| l.chomp.split(":", -1) }
          .select { |f| f.size >= 9 && ent_match?(spec, f[0]) }.map do |f|
            OvalEval.item(username: f[0], password: f[1], chg_lst: f[2], chg_allow: f[3],
                          chg_req: f[4], exp_warn: f[5], exp_inact: f[6], exp_date: f[7], flag: f[8])
          end
    end

    def probe_environmentvariable58(eng, href, obj, host)
      pid = Node.kid(obj, "pid")
      raise Unsupported, "environmentvariable58 with a pid" unless pid && Node.attrs(pid)["nil"] == "true"

      spec = ent(eng, href, obj, "name")
      host.environment.select { |k, _| ent_match?(spec, k) }
          .map { |k, v| OvalEval.item(pid: "", name: k, value: v) }
    end

    # linux-def inetlisteningservers_object (OVAL 5.11): protocol, local_address and local_port,
    # all three required, each compared with its own operation and datatype. The item carries
    # what OpenSCAP's probe fills in -- local/foreign address, port and full address, and, when
    # a process holds the socket, program_name, pid and user_id. Sockets come from
    # host.inet_sockets, which reads the kernel tables as OpenSCAP does (every row, any state).
    INET_ENTITIES = %w[protocol local_address local_port].freeze

    def probe_inetlisteningservers(eng, href, obj, host)
      Node.kids(obj).each do |k|
        next if INET_ENTITIES.include?(k[0]) || k[0] == "filter"

        raise Unsupported, "inetlisteningservers_object entity #{k[0]}"
      end
      specs = INET_ENTITIES.to_h do |n|
        [n, ent(eng, href, obj, n) || (raise EvalError, "inetlisteningservers_object without #{n}")]
      end
      host.inet_sockets.select { |s| specs.all? { |n, sp| ent_match?(sp, s[n.to_sym]) } }
          .map { |s| OvalEval.item(**s) }
    end

    def probe_interface(eng, href, obj, host)
      spec = ent(eng, href, obj, "name")
      host.interfaces.select { |i| ent_match?(spec, i[:name]) }
          .map { |i| OvalEval.item(name: i[:name], flag: i[:flags]) }
    end

    def probe_selinuxsecuritycontext(eng, href, obj, host)
      fe = Node.kid(obj, "filename")
      raise Unsupported, "selinuxsecuritycontext with a filename" unless fe && Node.attrs(fe)["nil"] == "true"

      vals, op, = ent(eng, href, obj, "path")
      raise Unsupported, "selinuxsecuritycontext path #{op}" unless op == "equals"

      vals.map do |pth|
        ctx = host.selinux_context(pth) or next nil
        user, role, type, level = ctx.split(":", 4)
        OvalEval.item(filepath: pth, path: pth, user: user, role: role, type: type,
                      low_sensitivity: level.to_s.split("-").first.to_s.split(":").first)
      end.compact
    end

    # rpm -V reports only the files that DIFFER. Collecting only those is exact when the object
    # keeps only failing files (an include filter on a *_differs = fail state) -- the only shape
    # SSG uses. Any other shape would need every packaged file as an item, so it raises.
    def probe_rpmverifyfile(eng, href, obj, host)
      filters = Node.kids_named(obj, "filter")
      fail_only = filters.any? do |f|
        Node.attrs(f)["action"] == "include" &&
          Node.kids(eng.node(href, Node.text(f))).any? { |e| e[0].end_with?("_differs") && e[2] == "fail" }
      end
      raise Unsupported, "rpmverifyfile without an include filter on a failing *_differs state" unless fail_only

      beh = Node.kid(obj, "behaviors")
      b = beh ? Node.attrs(beh) : {}
      nspec = ent(eng, href, obj, "name")
      fspec = ent(eng, href, obj, "filepath")
      names = nspec[1] == "equals" ? nspec[0] : nil
      raise Unsupported, "rpmverifyfile name #{nspec[1]} other than .*" if names.nil? && nspec[0] != [".*"]

      host.rpm_verify(names, nodigest: b["nomd5"] == "true", noghost: b["noghostfiles"] == "true")
          .select { |r| ent_match?(fspec, r[:path]) }.map do |r|
        fl = r[:flags]
        res = ->(i) { fl == "missing" ? "not performed" : { "." => "pass", "?" => "not performed" }.fetch(fl[i], "fail") }
        OvalEval.item(filepath: r[:path], name: r[:name].to_s, size_differs: res.(0), mode_differs: res.(1),
                      md5_differs: res.(2), filedigest_differs: res.(2), device_differs: res.(3),
                      link_mismatch: res.(4), ownership_differs: res.(5), group_differs: res.(6),
                      mtime_differs: res.(7), capabilities_differ: res.(8),
                      configuration_file: r[:attr] == "c", documentation_file: r[:attr] == "d",
                      ghost_file: r[:attr] == "g", license_file: r[:attr] == "l", readme_file: r[:attr] == "r")
      end
    end

    def probe_filehash58(eng, href, obj, host)
      htype = Node.text(Node.kid(obj, "hash_type")).to_s
      algo = { "SHA-256" => "sha256", "SHA-1" => "sha1", "SHA-512" => "sha512", "MD5" => "md5" }[htype] or
        raise Unsupported, "filehash58 hash_type #{htype}"
      file_candidates(eng, href, obj, host).map do |path, fname, st, full|
        st = content_stat(host, full, st)
        next nil unless st && st[:type] == "regular"

        h = host.hash(full, algo) or next nil
        OvalEval.item(filepath: full, path: path, filename: fname, hash_type: htype, hash: h)
      end.compact
    end
  end
end
