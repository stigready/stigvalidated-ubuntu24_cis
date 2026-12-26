# frozen_string_literal: true
#
# `oval_rule` -- the CINC resource every generated control calls.
#
#   rule = oval_rule('sshd_disable_root_login', OVAL_BUNDLE)
#   only_if(rule.not_applicable_reason) { rule.applicable? }
#   describe rule do
#     it { should be_compliant }
#   end
#
# Result mapping, and why:
#   OVAL true            -> compliant                 (pass)
#   OVAL false           -> not compliant             (fail)
#   platform false       -> control skipped, with the reason (not a pass; matches OpenSCAP's
#                           notapplicable, and the agreement gate compares the two)
#   platform error /
#   unknown / Unsupported-> the control RUNS and FAILS with the message. Only a platform that
#                           evaluates false (or has no live branch) may skip: a check that could
#                           not decide applicability must not read as "not applicable".
#   error / unknown /
#   Unsupported / crash  -> resource FAILS with the message. Never a pass.
#
# `fixture:` points the evaluator at a committed test fixture.

require "json"

class OvalRuleResource < Inspec.resource(1)
  name "oval_rule"
  desc "Evaluates one SSG rule's OVAL check (and its platform applicability) against the target."
  example "describe oval_rule('sshd_disable_root_login', OVAL_BUNDLE) { it { should be_compliant } }"

  # Parsed bundles and engines are shared across controls (one engine per bundle and host,
  # so collected objects are memoised across the whole run). Held on OvalEval, not on this
  # class: cinc-auditor wraps resource classes, so self.class is not this class at run time.
  OvalEval.const_set(:RUN_CACHE, { bundles: {}, engines: {} }) unless OvalEval.const_defined?(:RUN_CACHE)

  attr_reader :rule_id

  # opts is a positional Hash: the resource DSL does not forward Ruby keyword arguments.
  #
  # Construction NEVER raises. cinc-auditor reports a control whose resource raises during
  # construction as SKIPPED -- a broken bundle would read as N skips instead of N failures.
  # Any construction error is kept and fails the control when it is evaluated.
  def initialize(rule_id, bundle_json, opts = {})
    super()
    # cinc-auditor records a resource's constructor arguments as `resource_params` and writes
    # them into every JSON result. The bundle is ~2 MB, so a 362-control report was 726 MB and
    # most of the scan time was spent serialising it. Record the rule id only.
    @resource_params = [rule_id]
    @rule_id = rule_id
    fixture = (opts || {})[:fixture] || (opts || {})["fixture"]
    raise ArgumentError, "no OVAL bundle given (profile file missing?)" if bundle_json.nil?

    key = [bundle_json.hash, fixture]
    bundle = (OvalEval::RUN_CACHE[:bundles][bundle_json.hash] ||= JSON.parse(bundle_json))
    @rule = bundle["rules"].fetch(rule_id) { raise ArgumentError, "#{rule_id} not in the OVAL bundle" }
    host = fixture ? OvalEval::FixtureHost.new(fixture) : OvalEval::InspecHost.new(inspec)
    @engine = (OvalEval::RUN_CACHE[:engines][key] ||= OvalEval::Engine.new(bundle["oval"], host))
  rescue StandardError => e
    @init_error = "#{e.class}: #{e.message} (#{e.backtrace&.first})"
  end

  def platform_result
    return :error if @init_error

    @platform_result ||= platform(@rule["platform"])
  rescue StandardError => e
    @platform_error = e
    @platform_result = :error
  end

  # Only a platform that evaluates false skips the control. A construction error, a platform
  # that errored, or one that came out unknown is "applicable" so the control RUNS and fails --
  # none of them may turn into a skip.
  def applicable?
    return true if @init_error

    !%i[false not_applicable].include?(platform_result)
  end

  def not_applicable_reason
    "not applicable: platform evaluated #{platform_result} (SSG applicability, as OpenSCAP)"
  end

  def platform_failure
    return "platform check errored: #{@platform_error.class}: #{@platform_error.message}" if @platform_error

    "platform check errored: evaluated #{platform_result} -- neither applicable nor not applicable"
  end

  def result
    raise_failed("resource construction failed: #{@init_error}") if @init_error
    @result ||= begin
      raise_failed(platform_failure) unless platform_result == :true
      start = @engine.errors.size
      r = @engine.definition(*@rule.fetch("definition"))
      @why = @engine.errors[start..].uniq.first(3).join(" | ")
      r
    rescue Inspec::Exceptions::ResourceFailed
      raise
    rescue OvalEval::Unsupported => e
      raise_failed("OVAL construct not implemented: #{e.message} -- a gap in the evaluator, not a pass")
    rescue StandardError => e
      # An evaluator crash is a failure with a recognisable message, never an unclassified one.
      raise_failed("OVAL evaluator crashed: #{e.class}: #{e.message} (#{e.backtrace&.first})")
    end
  end

  def compliant?
    r = result
    return true if r == :true
    return false if r == :false

    raise_failed("OVAL evaluated #{r} -- neither pass nor fail#{@why.to_s.empty? ? "" : ": #{@why}"}")
  end

  # pass | fail | not_applicable | error: <why> -- for the fixture suite, which asserts the
  # verdict itself rather than using only_if.
  def verdict
    return "not_applicable" unless applicable?

    compliant? ? "pass" : "fail"
  rescue Inspec::Exceptions::ResourceFailed => e
    "error: #{e.message}"
  end

  def to_s
    "OVAL rule #{@rule_id}"
  end

  private

  def raise_failed(msg)
    raise Inspec::Exceptions::ResourceFailed, msg
  end

  def platform(expr)
    return :true if expr.nil?
    return @engine.definition(expr[1], expr[2]) if expr[0] == "def"

    r = OvalEval::Algebra.combine(expr[0].upcase, expr[2].map { |e| platform(e) })
    OvalEval::Algebra.negate(r, expr[1])
  end
end
