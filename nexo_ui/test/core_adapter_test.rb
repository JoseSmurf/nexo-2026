# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../core_adapter'

class CoreAdapterBoundaryTest < Minitest::Test
  def setup
    CoreAdapter.reset_runtime_state!
  end
  def with_stubbed_core_read_state(result)
    original = CoreAdapter.method(:read_core_state)
    CoreAdapter.singleton_class.send(:define_method, :read_core_state) do
      result
    end
    yield
  ensure
    CoreAdapter.singleton_class.send(:define_method, :read_core_state, original)
  end

  def test_core_state_payload_is_passed_through
    core_payload = {
      'system_status' => 'operational',
      'peers_count' => 7,
      'relay_status' => 'edge relay online',
      'network_mode' => 'hybrid',
      'mesh_status' => 'unstable',
      'ai_last_insight' => 'Core stream shows elevated ai confidence.',
      'recent_event_hash' => 'core-hash-01',
      'last_sync' => '2026-03-13 12:00:00 UTC',
      'last_event_hash' => 'event-hash-01',
      'event_type' => 'system_event:approved',
      'event_timestamp' => '2026-03-13 12:00:00 UTC',
      'event_origin' => 'core_engine',
      'event_channel' => 'system',
      'latest_change_source' => 'core_decision',
      'latest_change_kind' => 'event',
      'latest_change_summary' => 'approved decision',
      'latest_change_origin' => 'core_engine',
      'latest_change_timestamp' => '2026-03-13 12:00:00 UTC',
      'latest_change_channel' => 'system',
      'recent_events' => [
        {
          'hash' => 'event-1',
          'type' => 'system_event:approved',
          'timestamp' => '2026-03-13 12:00:00 UTC',
          'origin' => 'core_engine',
          'channel' => 'system',
        },
      ],
      'recent_ai_insights' => [
        {
          'text' => 'No anomaly patterns observed in this window.',
          'timestamp' => '2026-03-13 11:59:00 UTC',
          'type' => 'bootstrap',
          'origin' => 'core_engine',
        },
      ],
      'recent_chat_messages' => [
        {
          'hash' => 'chat-1',
          'origin' => 'node-a',
          'channel' => 'global',
          'text' => 'hello from core',
          'timestamp' => '2026-03-13 11:58:00 UTC',
        },
      ],
      'recent_flow' => [
        {
          'kind' => 'event',
          'origin' => 'core_engine',
          'summary' => 'approved decision',
          'timestamp' => '2026-03-13 12:00:00 UTC',
          'hash' => 'flow-event-1',
          'channel' => 'system',
        },
        {
          'kind' => 'chat',
          'origin' => 'ui_dashboard',
          'summary' => 'hello message sent',
          'timestamp' => '2026-03-13 11:58:30 UTC',
          'hash' => 'flow-chat-1',
          'channel' => 'global',
        },
      ],
    }

    state = CoreAdapter.normalize(core_payload, source: :core)

    assert_equal('operational', state[:system_status])
    assert_equal(7, state[:peers_count])
    assert_equal('edge relay online', state[:relay_status])
    assert_equal('hybrid', state[:network_mode])
    assert_equal('unstable', state[:mesh_status])
    assert_equal('Core stream shows elevated ai confidence.', state[:ai_last_insight])
    assert_equal('core-hash-01', state[:recent_event_hash])
    assert_equal('2026-03-13 12:00:00 UTC', state[:last_sync])

    assert_equal(1, state[:recent_events].length)
    assert_equal('event-1', state[:recent_events].first[:hash])

    assert_equal(1, state[:recent_ai_insights].length)
    assert_equal('No anomaly patterns observed in this window.', state[:recent_ai_insights].first[:text])

    assert_equal(1, state[:recent_chat_messages].length)
    assert_equal('chat-1', state[:recent_chat_messages].first[:hash])

    assert_equal(2, state[:recent_flow].length)
    assert_equal('event', state[:recent_flow].first[:kind])
    assert_equal('flow-event-1', state[:recent_flow].first[:hash])

    # Core-supplied latest_change_source must be preserved when present.
    assert_equal('core_decision', state[:latest_change_source])
    assert_equal('event', state[:latest_change_kind])
    assert_equal('approved decision', state[:latest_change_summary])
    assert_equal('core_engine', state[:latest_change_origin])
  end

  def test_core_missing_fields_do_not_trigger_fallback
    core_payload = {
      'system_status' => 'operational',
      'peers_count' => 3,
      'relay_status' => 'relay offline',
    }

    state = CoreAdapter.normalize(core_payload, source: :core)

    assert_equal([], state[:recent_events])
    assert_equal([], state[:recent_ai_insights])
    assert_equal([], state[:recent_chat_messages])
    assert_equal([], state[:recent_flow])
    assert_equal('', state[:latest_change_source].to_s)
  end

  # Real sources never get simulated collections mixed in: what the file
  # does not contain stays missing (declared via provenance), it is not
  # filled with invented events/insights/chat.
  def test_non_core_missing_events_stay_missing_not_simulated
    file_payload = {
      'system_status' => 'from_file',
    }

    state = CoreAdapter.normalize(file_payload, source: :file)

    assert_equal('from_file', state[:system_status])
    assert_equal([], state[:recent_events])
    assert_equal([], state[:recent_ai_insights])
    assert_equal([], state[:recent_chat_messages])
    assert_equal([], state[:recent_flow])
    assert_nil(state[:peers_count])
    assert_nil(state[:network_mode])
    assert_nil(state[:mesh_status])
    assert_nil(state[:recent_event_hash])
  end

  def test_file_trace_fields_are_only_secondary_derived_fields_not_rewritten_core_fields
    file_payload = {
      'system_status' => 'operational',
      'recent_flow' => [
        {
          'kind' => 'chat',
          'origin' => 'ui_dashboard',
          'summary' => 'manual review message',
          'timestamp' => '2026-03-13 12:00:00 UTC',
          'hash' => 'chat-flow',
          'channel' => 'global',
        },
      ],
    }

    state = CoreAdapter.normalize(file_payload, source: :file)

    # latest_change_* come from canonical flow synthesis when no core explicit source
    assert_equal('chat', state[:latest_change_kind])
    assert_equal('manual review message', state[:latest_change_summary])
    assert_equal('ui_dashboard', state[:latest_change_origin])
    assert_equal('global', state[:latest_change_channel])

    # latest_change_source is only auto-derived when not explicitly supplied.
    assert_equal('operator_action', state[:latest_change_source])
  end

  # Contract: when source is :core, first-order core fields are verbatim read-only.
  # UI-derived fields (latest_change_* and write_status family) may only be filled
  # by explicit core values or the documented derivation fallback path.
  def test_core_mode_contract_prevents_core_semantic_reinterpretation
    core_payload = {
      'system_status' => 'operational',
      'peers_count' => 11,
      'relay_status' => 'relay mesh online',
      'network_mode' => 'mesh',
      'mesh_status' => 'stable',
      'ai_last_insight' => 'Operator flow steady across window.',
      'recent_event_hash' => 'core-event-hash',
      'last_sync' => '2026-03-13 12:00:00 UTC',
      'last_event_hash' => 'explicit-last-event',
      'event_type' => 'system_event:blocked',
      'event_timestamp' => '2026-03-13 11:55:00 UTC',
      'event_origin' => 'core_engine',
      'event_channel' => 'system',
      'chat_send_available' => false,
      'chat_send_mode' => 'core_unavailable',
      'chat_send_reason' => 'policy denies writes',
      'recent_events' => [
        {
          'hash' => 'core-event-1',
          'type' => 'system_event:blocked',
          'timestamp' => '2026-03-13 11:55:00 UTC',
          'origin' => 'core_engine',
          'channel' => 'system',
        },
      ],
      'recent_ai_insights' => [
        {
          'text' => 'passive control update.',
          'timestamp' => '2026-03-13 11:54:00 UTC',
          'type' => 'observation',
          'origin' => 'core_system',
        },
      ],
      'recent_chat_messages' => [
        {
          'hash' => 'core-chat-1',
          'origin' => 'node-b',
          'channel' => 'global',
          'text' => 'core chat sample',
          'timestamp' => '2026-03-13 11:53:00 UTC',
        },
      ],
      'recent_flow' => [
        {
          'kind' => 'event',
          'origin' => 'core_engine',
          'summary' => 'blocked decision',
          'timestamp' => '2026-03-13 11:55:00 UTC',
          'hash' => 'core-flow-evt',
          'channel' => 'system',
        },
        {
          'kind' => 'chat',
          'origin' => 'ui_dashboard',
          'summary' => 'operator message',
          'timestamp' => '2026-03-13 11:56:00 UTC',
          'hash' => 'core-flow-chat',
          'channel' => 'global',
        },
      ],
      'latest_change_source' => 'core_decision',
      'latest_change_kind' => 'event',
      'latest_change_summary' => 'core explicit latest',
      'latest_change_origin' => 'core_engine',
      'latest_change_timestamp' => '2026-03-13 11:57:00 UTC',
      'latest_change_channel' => 'system',
    }

    state = CoreAdapter.normalize(core_payload, source: :core)

    core_verbatim_fields = {
      system_status: 'operational',
      peers_count: 11,
      relay_status: 'relay mesh online',
      network_mode: 'mesh',
      mesh_status: 'stable',
      ai_last_insight: 'Operator flow steady across window.',
      recent_event_hash: 'core-event-hash',
      last_sync: '2026-03-13 12:00:00 UTC',
      chat_send_available: false,
      chat_send_mode: 'core_unavailable',
      chat_send_reason: 'policy denies writes',
    }

    core_verbatim_fields.each do |key, value|
      assert_equal(value, state[key], "core-verbatim field was mutated: #{key}")
    end

    # recent_flow should be preserved from core (validated/canonicalized, not rebuilt from events/insights/chat in core mode).
    assert_equal([
      {
        kind: 'event',
        origin: 'core_engine',
        summary: 'blocked decision',
        timestamp: '2026-03-13 11:55:00 UTC',
        hash: 'core-flow-evt',
        channel: 'system',
      },
      {
        kind: 'chat',
        origin: 'ui_dashboard',
        summary: 'operator message',
        timestamp: '2026-03-13 11:56:00 UTC',
        hash: 'core-flow-chat',
        channel: 'global',
      },
    ], state[:recent_flow])

    # Explicit core latest_change_* fields are core-verbatim: preserved,
    # never re-derived over what the core actually said.
    assert_equal('core_decision', state[:latest_change_source])
    assert_equal('event', state[:latest_change_kind])
    assert_equal('core explicit latest', state[:latest_change_summary])
    assert_equal('core_engine', state[:latest_change_origin])
    assert_equal('2026-03-13 11:57:00 UTC', state[:latest_change_timestamp])
    assert_equal('system', state[:latest_change_channel])
  end

  # Contract: full build_state path in core mode.
  # Core fields are treated as read-only input, while derived UI fields are only
  # filled through explicit core values or documented fallback derivation.
  def test_build_state_contract_in_core_mode_with_stubbed_core_read
    core_payload = {
      'system_status' => 'operational',
      'peers_count' => 9,
      'relay_status' => 'core relay online',
      'network_mode' => 'hybrid',
      'mesh_status' => 'stable',
      'ai_last_insight' => 'Core stream is authoritative in this path.',
      'recent_event_hash' => 'core-hash-authoritative',
      'last_sync' => '2026-03-13T10:00:00Z',
      'last_event_hash' => 'core-last-event',
      'event_type' => 'system_event:approved',
      'event_timestamp' => '2026-03-13 10:00:00 UTC',
      'event_origin' => 'core_engine',
      'event_channel' => 'system',
      'chat_send_available' => true,
      'chat_send_mode' => 'core',
      'chat_send_reason' => '',
      'recent_events' => [
        {
          'hash' => 'event-alpha',
          'type' => 'system_event:approved',
          'timestamp' => '2026-03-13 09:59:00 UTC',
          'origin' => 'core_engine',
          'channel' => 'system',
        },
      ],
      'recent_ai_insights' => [
        {
          'text' => 'Flow is stable.',
          'timestamp' => '2026-03-13 09:58:00 UTC',
          'type' => 'observation',
          'origin' => 'core_engine',
        },
      ],
      'recent_chat_messages' => [
        {
          'hash' => 'chat-alpha',
          'origin' => 'node-a',
          'channel' => 'global',
          'text' => 'core chat from node-a',
          'timestamp' => '2026-03-13 09:58:30 UTC',
        },
      ],
      'recent_flow' => [
        {
          'kind' => 'event',
          'origin' => 'core_engine',
          'summary' => 'approved decision',
          'timestamp' => '2026-03-13 10:00:00 UTC',
          'hash' => 'flow-event-core',
          'channel' => 'system',
        },
        {
          'kind' => 'chat',
          'origin' => 'ui_dashboard',
          'summary' => 'ignored if explicitly reconstructed',
          'timestamp' => '2026-03-13 09:57:00 UTC',
          'hash' => 'flow-chat-core',
          'channel' => 'global',
        },
      ],
      # Omitted here to assert derivation from explicit recent_flow in core mode.
      # latest_change_* must follow adapter fallback derivation rules when not sent.
    }

    normalized_core_state = CoreAdapter.normalize(core_payload, source: :core)

    with_stubbed_core_read_state([normalized_core_state, 'ok']) do
      state, health, source, status, meta = CoreAdapter.build_state

      assert_equal('real', health)
      assert_equal('core', source)
      assert_equal('ok', status)
      assert_equal('live', meta[:degradation_level])
      assert_equal(CoreAdapter.core_state_url, meta[:origin])
      assert_operator(meta[:age_seconds], :>=, 0)
      assert_nil(meta[:core_error])
      assert_equal(meta[:origin], meta[:provenance][:peers_count][:origin])
      assert_equal(meta[:age_seconds], meta[:provenance][:peers_count][:age_seconds])

      # core-verbatim fields
      assert_equal('operational', state[:system_status])
      assert_equal(9, state[:peers_count])
      assert_equal('core relay online', state[:relay_status])
      assert_equal('hybrid', state[:network_mode])
      assert_equal('stable', state[:mesh_status])
      assert_equal('Core stream is authoritative in this path.', state[:ai_last_insight])
      assert_equal('core-hash-authoritative', state[:recent_event_hash])
      assert_equal('2026-03-13T10:00:00Z', state[:last_sync])
      assert_equal(true, state[:chat_send_available])
      assert_equal('core', state[:chat_send_mode])

      # recent_flow in core mode must remain payload-provided and not be rebuilt.
      assert_equal([
        {
          kind: 'event',
          origin: 'core_engine',
          summary: 'approved decision',
          timestamp: '2026-03-13 10:00:00 UTC',
          hash: 'flow-event-core',
          channel: 'system',
        },
        {
          kind: 'chat',
          origin: 'ui_dashboard',
          summary: 'ignored if explicitly reconstructed',
          timestamp: '2026-03-13 09:57:00 UTC',
          hash: 'flow-chat-core',
          channel: 'global',
        },
      ], state[:recent_flow])

      # latest_change_* follows documented derivation path only when not explicitly provided.
      assert_equal('event', state[:latest_change_kind])
      assert_equal('approved decision', state[:latest_change_summary])
      assert_equal('core_engine', state[:latest_change_origin])
      assert_equal('2026-03-13 10:00:00 UTC', state[:latest_change_timestamp])
      assert_equal('system', state[:latest_change_channel])
      assert_equal('core_decision', state[:latest_change_source])

      # UI must not use fallback semantics in core mode.
      assert_equal('writable', state[:write_status])
    end
  end
end
