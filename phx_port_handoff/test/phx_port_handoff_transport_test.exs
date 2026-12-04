defmodule PhxPortHandoff.TransportTest do
  use ExUnit.Case, async: false

  alias PhxPortHandoff.Native
  alias PhxPortHandoff.Transport

  # A TLS record header announcing a 512 byte ClientHello, followed by two bytes
  # of it. A peer that stops here is indistinguishable from a slow client until
  # the handshake deadline fires.
  @truncated_client_hello <<0x16, 0x03, 0x01, 512::16, 0x01, 0x00>>

  defmodule Endpoint do
    def init(options), do: options
    def call(conn, _options), do: Plug.Conn.send_resp(conn, 200, "handoff")
  end

  setup_all do
    tls =
      :public_key.pkix_test_data(%{
        root: [key: {:rsa, 2048, 65_537}],
        peer: [key: {:rsa, 2048, 65_537}]
      })

    %{tls: tls}
  end

  @tag :sender_topology
  test "the receiving VM does not run the PHXP descriptor sender" do
    {_source, in_vm_sends} =
      __ENV__.file
      |> File.read!()
      |> Code.string_to_quoted!()
      |> Macro.prewalk([], fn
        {{:., _, [:socket, :sendmsg]}, metadata, _} = node, calls ->
          {node, [Keyword.fetch!(metadata, :line) | calls]}

        node, calls ->
          {node, calls}
      end)

    assert in_vm_sends == [],
           "PHXP sendmsg must run outside the receiving VM; in-VM calls at #{inspect(in_vm_sends, charlists: :as_lists)}"
  end

  @tag :sender_topology
  test "a failed fixture callback terminates and reaps its external sender" do
    reference = make_ref()
    path = Path.join(temporary_directory(), "unused.sock")

    assert_raise RuntimeError, "fixture callback failed", fn ->
      with_sender(path, fn sender, _port ->
        send(self(), {reference, sender})
        raise "fixture callback failed"
      end)
    end

    assert_receive {^reference, sender}
    assert Port.info(sender) == nil
  end

  @tag :local_accept
  @tag timeout: 30_000
  test "accept does not wait for a connected node's global lock server" do
    path = Path.join(temporary_directory(), "handoff.sock")
    cookie = Base.encode16(:crypto.strong_rand_bytes(16))

    with_peer(cookie, fn receiver, receiver_node ->
      with_peer(cookie, fn remote, remote_node ->
        assert :ok = :peer.call(receiver, :code, :add_paths, [:code.get_path()])

        assert {:ok, _apps} =
                 :peer.call(receiver, :application, :ensure_all_started, [:phx_port_handoff])

        assert true = :peer.call(receiver, :net_kernel, :connect_node, [remote_node])
        assert :ok = :peer.call(receiver, :global, :sync, [])
        assert [remote_node] == :peer.call(receiver, :erlang, :nodes, [])
        assert [receiver_node] == :peer.call(remote, :erlang, :nodes, [])
        assert :ok = :peer.call(remote, :sys, :suspend, [:global_name_server, 1_000])

        try do
          probe =
            quote do
              {:ok, broker} = PhxPortHandoff.Native.listen(unquote(path))
              :ok = PhxPortHandoff.Native.close_listener(broker)
              {:error, :closed} = PhxPortHandoff.Native.accept(broker)
              accept = Task.async(fn -> PhxPortHandoff.accept(broker) end)

              try do
                Task.yield(accept, 1_000)
              after
                Task.shutdown(accept, :brutal_kill)
              end
            end

          assert {{:ok, {:error, :closed}}, _binding} =
                   :peer.call(receiver, Code, :eval_quoted, [probe], 5_000)
        after
          assert :ok = :peer.call(remote, :sys, :resume, [:global_name_server, 1_000])
        end
      end)
    end)
  end

  @tag :local_accept
  @tag timeout: 30_000
  test "concurrent direct callers serialize accepts and own distinct descriptors" do
    path = Path.join(temporary_directory(), "handoff.sock")
    assert {:ok, broker} = Native.listen(path)
    parent = self()

    accepts =
      for _ <- 1..2 do
        Task.async(fn ->
          receive do
            :accept -> :ok
          end

          {:ok, socket, receipt, metadata} = PhxPortHandoff.accept(broker)
          :ok = :gen_tcp.controlling_process(socket, parent)
          :ok = Native.adopted(receipt)
          {socket, receipt, metadata}
        end)
      end

    assert 1 = :erlang.trace_pattern({Native, :accept, 1}, true, [:local])

    try do
      for accept <- accepts do
        assert 1 = :erlang.trace(accept.pid, true, [:call])
        send(accept.pid, :accept)
      end

      assert_receive {:trace, first_pid, :call, {Native, :accept, [^broker]}}, 1_000
      [second] = Enum.reject(accepts, &(&1.pid == first_pid))
      second_pid = second.pid
      refute_receive {:trace, ^second_pid, :call, {Native, :accept, [^broker]}}, 100
      :erlang.trace(first_pid, false, [:call])

      sockets =
        for {accept, payload} <- [
              {Enum.find(accepts, &(&1.pid == first_pid)), "first"},
              {second, "second"}
            ] do
          with_sender(path, fn sender, port ->
            assert {:ok, client} =
                     :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 5_000)

            try do
              assert :ok = :gen_tcp.send(client, payload)
              assert finish_child(sender) == "ADOPTED\n"
              {socket, receipt, metadata} = Task.await(accept, 5_000)
              assert metadata.sni == "localhost"
              assert {:ok, ^payload} = :gen_tcp.recv(socket, 0, 1_000)
              assert :ok = :gen_tcp.close(socket)
              {socket, receipt}
            after
              :gen_tcp.close(client)
            end
          end)
        end

      assert_receive {:trace, ^second_pid, :call, {Native, :accept, [^broker]}}, 1_000
      assert [{first_socket, first_receipt}, {second_socket, second_receipt}] = sockets
      refute first_socket == second_socket
      refute first_receipt == second_receipt
      assert :ok = Native.close_listener(broker)
      assert {:error, :closed} = PhxPortHandoff.accept(broker)
    after
      :erlang.trace_pattern({Native, :accept, 1}, false, [:local])
      Native.close_listener(broker)
      Enum.each(accepts, &Task.shutdown(&1, :brutal_kill))
    end
  end

  @tag timeout: 45_000
  test "configured endpoint resolves TLS files relative to its OTP application", %{tls: tls} do
    runtime = temporary_directory()
    previous_runtime = System.get_env("PHX_PORT_RUNTIME_DIR")
    System.put_env("PHX_PORT_RUNTIME_DIR", runtime)

    relative_directory = "priv/handoff-test-#{:os.getpid()}-#{System.unique_integer([:positive])}"
    certificate_directory = Application.app_dir(:phx_port_handoff, relative_directory)
    File.mkdir!(certificate_directory)
    File.chmod!(certificate_directory, 0o700)
    {key_type, key} = Keyword.fetch!(tls, :key)

    File.write!(
      Path.join(certificate_directory, "key.pem"),
      :public_key.pem_encode([{key_type, key, :not_encrypted}])
    )

    File.write!(
      Path.join(certificate_directory, "cert.pem"),
      :public_key.pem_encode([{:Certificate, Keyword.fetch!(tls, :cert), :not_encrypted}])
    )

    Application.put_env(:phx_port_handoff, Endpoint,
      https: [
        keyfile: Path.join(relative_directory, "key.pem"),
        certfile: Path.join(relative_directory, "cert.pem")
      ]
    )

    on_exit(fn ->
      Application.delete_env(:phx_port_handoff, Endpoint)
      File.rm_rf!(certificate_directory)

      if previous_runtime,
        do: System.put_env("PHX_PORT_RUNTIME_DIR", previous_runtime),
        else: System.delete_env("PHX_PORT_RUNTIME_DIR")
    end)

    start_supervised!(
      {PhxPortHandoff,
       otp_app: :phx_port_handoff, endpoint: Endpoint, identity: {:workload, "relative-tls-test"}}
    )

    assert File.exists?(PhxPortHandoff.endpoint_path({:workload, "relative-tls-test"}, "https"))

    # Proves the relative certfile and keyfile were resolved and actually
    # served, and that :otp_app never leaks into the server-side TLS options.
    path = PhxPortHandoff.endpoint_path({:workload, "relative-tls-test"}, "https")
    assert handoff_request(path, tls) =~ "200 OK"
  end

  test "handshake deadline defaults to five seconds and rejects unbounded values" do
    assert %Transport{}.handshake_timeout == 5_000

    for invalid <- [:infinity, 0, -1, nil, 1.5] do
      assert {:error, {:invalid_handshake_timeout, ^invalid}} =
               Transport.listen(443,
                 handoff_path: Path.join(temporary_directory(), "handoff.sock"),
                 handshake_timeout: invalid
               )
    end
  end

  for {name, options, timeout} <- [
        {"configured", [handshake_timeout: 250], 250},
        {"default", [], 5_000}
      ] do
    @tag :public_handshake_timeout
    @tag timeout: 45_000
    test "#{name} child handshake deadline preserves ordinary endpoint TLS", %{tls: tls} do
      timeout = unquote(timeout)

      https = [
        ip: {127, 0, 0, 1},
        port: 0,
        thousand_island_options: [num_acceptors: 1, transport_options: tls]
      ]

      {child_options, path} = configure_endpoint(https)
      start_supervised!({PhxPortHandoff, child_options ++ unquote(options)})

      ordinary =
        start_supervised!({Bandit, [plug: Endpoint, scheme: :https, startup_log: false] ++ https})

      assert {:ok, {{127, 0, 0, 1}, port}} = ThousandIsland.listener_info(ordinary)
      assert port in 1..65_535
      assert Application.fetch_env!(:phx_port_handoff, Endpoint)[:https] == https

      reference = make_ref()

      :ok =
        :telemetry.attach(
          reference,
          [:thousand_island, :connection, :stop],
          &__MODULE__.report_connection_stop/4,
          {self(), reference}
        )

      on_exit(fn -> :telemetry.detach(reference) end)

      with_sender(path, fn sender, port ->
        {:ok, client} =
          :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, nodelay: true], 5_000)

        try do
          {:ok, {_, peer_port}} = :inet.sockname(client)
          :ok = :gen_tcp.send(client, @truncated_client_hello)
          assert finish_child(sender) == "ADOPTED\n"
          assert {:error, :closed} = :gen_tcp.recv(client, 0, timeout + 1_000)

          assert_receive {^reference, %{duration: duration},
                          %{remote_port: ^peer_port, error: :timeout}},
                         1_000

          elapsed = System.convert_time_unit(duration, :native, :millisecond)
          assert elapsed >= timeout
          assert elapsed < timeout + 1_000
        after
          :gen_tcp.close(client)
        end
      end)

      assert handoff_request(path, tls) =~ "200 OK"
    end
  end

  @tag :public_handshake_timeout
  test "configured child rejects invalid handshake deadlines before binding", %{tls: tls} do
    {child_options, path} =
      configure_endpoint(thousand_island_options: [transport_options: tls])

    for invalid <- [:infinity, 0, -1, nil, 1.5, "250", true] do
      assert {:error, reason} =
               start_supervised({PhxPortHandoff, child_options ++ [handshake_timeout: invalid]})

      assert inspect(reason) =~ inspect({:invalid_handshake_timeout, invalid})
      refute File.exists?(path)
    end
  end

  @tag timeout: 30_000
  test "a stalled peer cannot hold an imported socket past the handshake deadline", %{tls: tls} do
    {listener, path, server} = start_handoff([handshake_timeout: 250] ++ tls)

    try do
      with_sender(path, fn sender, port ->
        {:ok, client} =
          :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, nodelay: true], 5_000)

        try do
          :ok = :gen_tcp.send(client, @truncated_client_hello)
          assert finish_child(sender) == "ADOPTED\n"

          assert {:ok, outcome} = Task.yield(server, 20_000)
          assert outcome.accepted_timeout == 250
          assert outcome.result == {:error, :timeout}
          assert outcome.elapsed < 5_000
          assert outcome.closed?
          assert {:error, :closed} = :gen_tcp.recv(client, 0, 5_000)
        after
          :gen_tcp.close(client)
        end
      end)
    after
      Transport.close(listener)
      Task.shutdown(server)
    end
  end

  @tag timeout: 30_000
  test "peer closing control socket mid-handshake returns :econnaborted on accept", %{tls: tls} do
    path = Path.join(temporary_directory(), "handoff.sock")
    assert {:ok, broker} = Native.listen(path)

    try do
      abort_after_hello(path)
      assert {:error, :econnaborted} = PhxPortHandoff.accept(broker)

      accept_after_ready = Task.async(fn -> PhxPortHandoff.accept(broker) end)
      abort_after_ready(path)
      assert {:error, :econnaborted} = Task.await(accept_after_ready, 5_000)
    after
      Native.close_listener(broker)
    end

    transport_path = Path.join(temporary_directory(), "transport-handoff.sock")
    assert {:ok, listener} = Transport.listen(443, [handoff_path: transport_path] ++ tls)

    try do
      abort_after_hello(transport_path)
      assert {:error, :econnaborted} = Transport.accept(listener)

      accept_after_ready = Task.async(fn -> Transport.accept(listener) end)
      abort_after_ready(transport_path)
      assert {:error, :econnaborted} = Task.await(accept_after_ready, 5_000)
    after
      Transport.close(listener)
    end
  end

  @tag timeout: 30_000
  test "ThousandIsland acceptor survives aborted handoffs and serves a normal handoff", %{
    tls: tls
  } do
    {child_options, path} =
      configure_endpoint(
        ip: {127, 0, 0, 1},
        port: 0,
        thousand_island_options: [transport_options: tls]
      )

    reference = make_ref()

    :ok =
      :telemetry.attach_many(
        reference,
        [
          [:thousand_island, :acceptor, :start],
          [:thousand_island, :acceptor, :econnaborted],
          [:thousand_island, :acceptor, :stop]
        ],
        &__MODULE__.report_acceptor_event/4,
        {self(), reference}
      )

    on_exit(fn -> :telemetry.detach(reference) end)

    start_supervised!({PhxPortHandoff, child_options})

    assert_receive {^reference, [:thousand_island, :acceptor, :start], _measurements,
                    %{telemetry_span_context: acceptor_span}},
                   1_000

    abort_after_hello(path)

    assert_receive {^reference, [:thousand_island, :acceptor, :econnaborted], _measurements,
                    %{telemetry_span_context: ^acceptor_span}},
                   1_000

    abort_after_ready(path)

    assert_receive {^reference, [:thousand_island, :acceptor, :econnaborted], _measurements,
                    %{telemetry_span_context: ^acceptor_span}},
                   1_000

    refute_receive {^reference, [:thousand_island, :acceptor, :stop], _, _}, 50
    refute_receive {^reference, [:thousand_island, :acceptor, :start], _, _}, 50

    assert handoff_request(path, tls) =~ "200 OK"
  end

  @tag timeout: 30_000
  test "peer closing before HELLO returns :econnaborted on accept" do
    path = Path.join(temporary_directory(), "handoff.sock")
    assert {:ok, broker} = Native.listen(path)

    try do
      abort_before_hello(path)
      assert {:error, :econnaborted} = PhxPortHandoff.accept(broker)
    after
      Native.close_listener(broker)
    end
  end

  @tag timeout: 30_000
  test "stalled peer hitting CONTROL_TIMEOUT aborts cleanly and keeps acceptor running", %{
    tls: tls
  } do
    {child_options, path} =
      configure_endpoint(
        ip: {127, 0, 0, 1},
        port: 0,
        thousand_island_options: [transport_options: tls]
      )

    reference = make_ref()

    :ok =
      :telemetry.attach_many(
        reference,
        [
          [:thousand_island, :acceptor, :start],
          [:thousand_island, :acceptor, :econnaborted],
          [:thousand_island, :acceptor, :stop],
          [:thousand_island, :acceptor, :spawn_error]
        ],
        &__MODULE__.report_acceptor_event/4,
        {self(), reference}
      )

    on_exit(fn -> :telemetry.detach(reference) end)

    start_supervised!({PhxPortHandoff, child_options})

    assert_receive {^reference, [:thousand_island, :acceptor, :start], _measurements,
                    %{telemetry_span_context: acceptor_span}},
                   1_000

    # 1. Peer connects and stalls without sending HELLO -> 2s CONTROL_TIMEOUT.
    {:ok, stalled_before_hello} = :socket.open(:local, control_socket_type(), :default)
    on_exit(fn -> :socket.close(stalled_before_hello) end)
    :ok = :socket.connect(stalled_before_hello, %{family: :local, path: path}, 1_000)

    assert_receive {^reference, [:thousand_island, :acceptor, :econnaborted], _measurements,
                    %{telemetry_span_context: ^acceptor_span}},
                   4_000

    :socket.close(stalled_before_hello)

    # 2. Peer sends HELLO, reads READY, and stalls before HANDOFF -> 2s CONTROL_TIMEOUT.
    {:ok, stalled_after_ready} = :socket.open(:local, control_socket_type(), :default)
    on_exit(fn -> :socket.close(stalled_after_ready) end)
    :ok = :socket.connect(stalled_after_ready, %{family: :local, path: path}, 1_000)
    :ok = :socket.send(stalled_after_ready, phxp_empty_frame(1), 1_000)
    expected_ready = phxp_empty_frame(2)
    assert ^expected_ready = recv_exact_control(stalled_after_ready, 40)

    assert_receive {^reference, [:thousand_island, :acceptor, :econnaborted], _measurements,
                    %{telemetry_span_context: ^acceptor_span}},
                   4_000

    :socket.close(stalled_after_ready)

    refute_receive {^reference, [:thousand_island, :acceptor, :stop], _, _}, 50
    refute_receive {^reference, [:thousand_island, :acceptor, :start], _, _}, 50
    refute_receive {^reference, [:thousand_island, :acceptor, :spawn_error], _, _}, 50

    assert handoff_request(path, tls) =~ "200 OK"
  end

  @tag timeout: 30_000
  test "disconnect on adopted releases connection_id and preserves adopted client connection", %{
    tls: tls
  } do
    # Part 1: Direct Native.adopted/1 returns :econnaborted on peer disconnect and
    # releases connection_id so the same connection_id can be used again cleanly.
    path = Path.join(temporary_directory(), "direct-adopted.sock")
    assert {:ok, broker} = Native.listen(path)
    connection_id_hex = String.duplicate("ab", 16)

    try do
      with_sender_args(
        path,
        ["--mode", "drop_after_handoff", "--connection-id", connection_id_hex],
        fn sender, port ->
          assert {:ok, client} =
                   :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 5_000)

          try do
            accept_task = Task.async(fn -> PhxPortHandoff.accept(broker) end)
            assert finish_child(sender) == "SENT_AND_CLOSED\n"
            assert {:ok, socket, receipt, _meta} = Task.await(accept_task, 5_000)

            try do
              assert {:error, :econnaborted} = Native.adopted(receipt)
            after
              :gen_tcp.close(socket)
            end
          after
            :gen_tcp.close(client)
          end
        end
      )

      # Reusing the exact same connection_id must now succeed because respond/3
      # removed it from broker.connection_ids even though send failed.
      with_sender_args(path, ["--connection-id", connection_id_hex], fn sender, port ->
        assert {:ok, client} =
                 :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 5_000)

        try do
          assert {:ok, socket, receipt, _meta} = PhxPortHandoff.accept(broker)

          try do
            assert :ok = Native.adopted(receipt)
            assert finish_child(sender) == "ADOPTED\n"
          after
            :gen_tcp.close(socket)
          end
        after
          :gen_tcp.close(client)
        end
      end)
    after
      Native.close_listener(broker)
    end

    # Part 2: Full Bandit/ThousandIsland path when sender drops control UDS and its
    # TCP fd copy immediately after SCM_RIGHTS (simulating phx-port 1s ADOPTED timeout):
    # Transport.controlling_process/2 succeeds and the adopted TLS request completes.
    {child_options, server_path} =
      configure_endpoint(
        ip: {127, 0, 0, 1},
        port: 0,
        thousand_island_options: [transport_options: tls]
      )

    reference = make_ref()

    :ok =
      :telemetry.attach_many(
        reference,
        [
          [:thousand_island, :acceptor, :start],
          [:thousand_island, :acceptor, :stop],
          [:thousand_island, :acceptor, :spawn_error]
        ],
        &__MODULE__.report_acceptor_event/4,
        {self(), reference}
      )

    on_exit(fn -> :telemetry.detach(reference) end)

    start_supervised!({PhxPortHandoff, child_options})

    assert_receive {^reference, [:thousand_island, :acceptor, :start], _, _}, 1_000

    assert handoff_request(
             server_path,
             tls,
             ["--mode", "drop_after_handoff"],
             "SENT_AND_CLOSED\n"
           ) =~
             "200 OK"

    refute_receive {^reference, [:thousand_island, :acceptor, :stop], _, _}, 50
    refute_receive {^reference, [:thousand_island, :acceptor, :spawn_error], _, _}, 50
  end

  @tag timeout: 30_000
  test "non-disconnect protocol and descriptor errors are preserved and not concealed as :econnaborted",
       %{tls: tls} do
    path = Path.join(temporary_directory(), "errors.sock")
    assert {:ok, broker} = Native.listen(path)

    try do
      # 1. Malformed PHXP header -> explicit binary error, never :econnaborted.
      {:ok, bad_magic} = :socket.open(:local, control_socket_type(), :default)

      try do
        :ok = :socket.connect(bad_magic, %{family: :local, path: path}, 1_000)
        :ok = :socket.send(bad_magic, <<"XXXX", 1, 1, 0::16, 0::256>>, 1_000)
        assert {:error, reason} = PhxPortHandoff.accept(broker)
        assert is_binary(reason)
        assert reason =~ "header is invalid"
      after
        :socket.close(bad_magic)
      end

      # 2. Zero descriptors with valid HANDOFF -> REJECTED(1) + explicit error.
      with_sender_args(path, ["--mode", "zero_fds"], fn sender, _port ->
        accept_task = Task.async(fn -> PhxPortHandoff.accept(broker) end)
        assert {:error, reason} = Task.await(accept_task, 5_000)
        assert is_binary(reason)
        assert reason =~ "exactly one descriptor"
        assert finish_child(sender) == "REJECTED 1\n"
      end)

      # 3. Non-TCP Unix socket descriptor -> REJECTED(1) + explicit error.
      with_sender_args(path, ["--mode", "unix_fd"], fn sender, _port ->
        accept_task = Task.async(fn -> PhxPortHandoff.accept(broker) end)
        assert {:error, reason} = Task.await(accept_task, 5_000)
        assert is_binary(reason)
        assert reason =~ "not a connected TCP stream socket"
        assert finish_child(sender) == "REJECTED 1\n"
      end)

      # 4. Duplicate active connection_id -> REJECTED(2) + explicit error.
      duplicate_id_hex = String.duplicate("cd", 16)

      with_sender_args(
        path,
        ["--mode", "drop_after_handoff", "--connection-id", duplicate_id_hex],
        fn holder_sender, holder_port ->
          assert {:ok, holder_client} =
                   :gen_tcp.connect({127, 0, 0, 1}, holder_port, [:binary, active: false], 5_000)

          try do
            accept_task = Task.async(fn -> PhxPortHandoff.accept(broker) end)
            assert finish_child(holder_sender) == "SENT_AND_CLOSED\n"
            # Accept without calling Native.adopted/1 yet so connection_id remains active.
            assert {:ok, holder_socket, holder_receipt, _meta} = Task.await(accept_task, 5_000)

            try do
              with_sender_args(path, ["--connection-id", duplicate_id_hex], fn dup_sender,
                                                                               dup_port ->
                assert {:ok, dup_client} =
                         :gen_tcp.connect(
                           {127, 0, 0, 1},
                           dup_port,
                           [:binary, active: false],
                           5_000
                         )

                try do
                  dup_accept_task = Task.async(fn -> PhxPortHandoff.accept(broker) end)
                  assert {:error, reason} = Task.await(dup_accept_task, 5_000)
                  assert is_binary(reason)
                  assert reason =~ "duplicate handoff connection identifier"
                  assert finish_child(dup_sender) == "REJECTED 2\n"
                after
                  :gen_tcp.close(dup_client)
                end
              end)

              assert {:error, :econnaborted} = Native.adopted(holder_receipt)
            after
              :gen_tcp.close(holder_socket)
            end
          after
            :gen_tcp.close(holder_client)
          end
        end
      )

      # Verify broker remains healthy and serves a normal TLS request via Transport.
      Native.close_listener(broker)

      {child_options, server_path} =
        configure_endpoint(
          ip: {127, 0, 0, 1},
          port: 0,
          thousand_island_options: [transport_options: tls]
        )

      start_supervised!({PhxPortHandoff, child_options})
      assert handoff_request(server_path, tls) =~ "200 OK"
    after
      Native.close_listener(broker)
    end
  end

  @tag timeout: 45_000
  test "workload survives SIGSTOP/SIGCONT pause without acceptor crash or FD leak", %{tls: tls} do
    cookie = Base.encode16(:crypto.strong_rand_bytes(16))
    runtime = temporary_directory()
    identity = {:workload, "sigstop-recovery-test"}

    with_peer(cookie, fn peer, _peer_node ->
      assert :ok = :peer.call(peer, :code, :add_paths, [:code.get_path()])

      assert {:ok, _apps} =
               :peer.call(peer, :application, :ensure_all_started, [:phx_port_handoff])

      assert {:ok, _apps} = :peer.call(peer, :application, :ensure_all_started, [:bandit])

      setup_code =
        quote do
          defmodule PeerHandoffEndpoint do
            def init(options), do: options
            def call(conn, _options), do: Plug.Conn.send_resp(conn, 200, "handoff")

            def report(event, _measurements, metadata, table) do
              :ets.insert(table, {System.unique_integer([:monotonic]), event, metadata})
            end

            def events(table) do
              table
              |> :ets.tab2list()
              |> Enum.sort_by(&elem(&1, 0))
              |> Enum.map(fn {_seq, event, metadata} -> {event, metadata} end)
            end
          end

          System.put_env("PHX_PORT_RUNTIME_DIR", unquote(runtime))

          Application.put_env(:phx_port_handoff, PeerHandoffEndpoint,
            https: [
              ip: {127, 0, 0, 1},
              port: 0,
              thousand_island_options: [transport_options: unquote(tls)]
            ]
          )

          parent = self()

          spawn(fn ->
            table = :ets.new(:peer_acceptor_events, [:named_table, :public, :ordered_set])
            reference = make_ref()

            :ok =
              :telemetry.attach_many(
                reference,
                [
                  [:thousand_island, :acceptor, :start],
                  [:thousand_island, :acceptor, :econnaborted],
                  [:thousand_island, :acceptor, :stop],
                  [:thousand_island, :acceptor, :spawn_error]
                ],
                &PeerHandoffEndpoint.report/4,
                table
              )

            {:ok, _sup} =
              PhxPortHandoff.start_link(
                otp_app: :phx_port_handoff,
                endpoint: PeerHandoffEndpoint,
                identity: unquote(identity)
              )

            send(parent, :peer_ready)
            Process.sleep(:infinity)
          end)

          receive do
            :peer_ready -> :ok
          end

          table = :peer_acceptor_events

          {PhxPortHandoff.endpoint_path(unquote(identity), "https"), table}
        end

      {{path, table}, _binding} = :peer.call(peer, Code, :eval_quoted, [setup_code], 5_000)

      acceptor_span =
        eventually(fn ->
          events = :peer.call(peer, PeerHandoffEndpoint, :events, [table])

          assert [{[:thousand_island, :acceptor, :start], %{telemetry_span_context: span}}] =
                   Enum.filter(events, fn {event, _} ->
                     event == [:thousand_island, :acceptor, :start]
                   end)

          span
        end)

      # Baseline normal request before pause.
      assert handoff_request(path, tls) =~ "200 OK"

      peer_os_pid = List.to_string(:peer.call(peer, :os, :getpid, []))
      baseline_fds = open_fd_count(peer_os_pid)
      baseline_ports = length(:peer.call(peer, :erlang, :ports, []))

      # Freeze the entire workload BEAM process via SIGSTOP.
      assert {"", 0} = System.cmd("kill", ["-STOP", peer_os_pid])

      try do
        # While frozen, queue 5 handoffs that send HELLO, time out, and disconnect.
        for _ <- 1..5 do
          abort_after_hello(path)
        end
      after
        assert {"", 0} = System.cmd("kill", ["-CONT", peer_os_pid])
      end

      eventually(fn ->
        events = :peer.call(peer, PeerHandoffEndpoint, :events, [table])

        aborts =
          Enum.filter(events, fn {event, meta} ->
            event == [:thousand_island, :acceptor, :econnaborted] and
              meta.telemetry_span_context == acceptor_span
          end)

        assert length(aborts) == 5
      end)

      events = :peer.call(peer, PeerHandoffEndpoint, :events, [table])

      assert Enum.count(events, fn {event, _} ->
               event == [:thousand_island, :acceptor, :start]
             end) == 1

      assert Enum.count(events, fn {event, _} ->
               event in [
                 [:thousand_island, :acceptor, :stop],
                 [:thousand_island, :acceptor, :spawn_error]
               ]
             end) == 0

      # Post-pause recovery: both a post-SCM_RIGHTS UDS disconnect and a fresh
      # normal TLS handoff must succeed immediately.
      assert handoff_request(path, tls, ["--mode", "drop_after_handoff"], "SENT_AND_CLOSED\n") =~
               "200 OK"

      assert handoff_request(path, tls) =~ "200 OK"

      # Allow async port monitor / socket cleanup to settle and verify no FD/port leak.
      eventually(fn ->
        assert length(:peer.call(peer, :erlang, :ports, [])) <= baseline_ports

        if baseline_fds != nil do
          assert open_fd_count(peer_os_pid) <= baseline_fds
        end
      end)
    end)
  end

  def report_connection_stop(_event, measurements, metadata, {pid, reference}) do
    send(pid, {reference, measurements, metadata})
  end

  def report_acceptor_event(event, measurements, metadata, {pid, reference}) do
    send(pid, {reference, event, measurements, metadata})
  end

  defp abort_before_hello(path) do
    {:ok, control} = :socket.open(:local, control_socket_type(), :default)

    try do
      :ok = :socket.connect(control, %{family: :local, path: path}, 1_000)
    after
      :socket.close(control)
    end
  end

  defp abort_after_hello(path) do
    {:ok, control} = :socket.open(:local, control_socket_type(), :default)

    try do
      :ok = :socket.connect(control, %{family: :local, path: path}, 1_000)
      :ok = :socket.send(control, phxp_empty_frame(1), 1_000)
    after
      :socket.close(control)
    end
  end

  defp abort_after_ready(path) do
    {:ok, control} = :socket.open(:local, control_socket_type(), :default)

    try do
      :ok = :socket.connect(control, %{family: :local, path: path}, 1_000)
      :ok = :socket.send(control, phxp_empty_frame(1), 1_000)
      expected_ready = phxp_empty_frame(2)
      assert ^expected_ready = recv_exact_control(control, 40)
    after
      :socket.close(control)
    end
  end

  defp recv_exact_control(socket, expected_bytes) do
    recv_exact_control(socket, expected_bytes, <<>>)
  end

  defp recv_exact_control(_socket, 0, acc), do: acc

  defp recv_exact_control(socket, remaining, acc) do
    {:ok, chunk} = :socket.recv(socket, remaining, 1_000)
    recv_exact_control(socket, remaining - byte_size(chunk), acc <> chunk)
  end

  defp control_socket_type do
    if :os.type() == {:unix, :linux}, do: :seqpacket, else: :stream
  end

  defp phxp_empty_frame(type) do
    <<"PHXP", 1, type, 0::16, 0::128, 0::32, 0::64, 0::16, 0::16>>
  end

  defp configure_endpoint(https) do
    runtime = temporary_directory()
    previous_runtime = System.get_env("PHX_PORT_RUNTIME_DIR")
    previous_endpoint = Application.fetch_env(:phx_port_handoff, Endpoint)
    System.put_env("PHX_PORT_RUNTIME_DIR", runtime)
    Application.put_env(:phx_port_handoff, Endpoint, https: https)

    on_exit(fn ->
      if previous_runtime,
        do: System.put_env("PHX_PORT_RUNTIME_DIR", previous_runtime),
        else: System.delete_env("PHX_PORT_RUNTIME_DIR")

      case previous_endpoint do
        {:ok, options} -> Application.put_env(:phx_port_handoff, Endpoint, options)
        :error -> Application.delete_env(:phx_port_handoff, Endpoint)
      end
    end)

    identity = {:workload, "handshake-timeout-test"}

    {[otp_app: :phx_port_handoff, endpoint: Endpoint, identity: identity],
     PhxPortHandoff.endpoint_path(identity, "https")}
  end

  defp start_handoff(listen_options) do
    path = Path.join(temporary_directory(), "handoff.sock")
    {:ok, listener} = Transport.listen(443, [handoff_path: path] ++ listen_options)

    server =
      Task.async(fn ->
        {:ok, raw} = Transport.accept(listener)
        :ok = Transport.controlling_process(raw, self())
        started = System.monotonic_time(:millisecond)
        result = Transport.handshake(raw)

        %{
          accepted_timeout: raw.handshake_timeout,
          result: result,
          elapsed: System.monotonic_time(:millisecond) - started,
          closed?: :erlang.port_info(raw.socket) == :undefined
        }
      end)

    {listener, path, server}
  end

  # The sender, not the TCP peer, shares the imported open file description.
  # Keep it outside this VM and never change its O_NONBLOCK flags after delivery.
  defp handoff_request(path, tls, sender_args \\ [], expected_sender_output \\ "ADOPTED\n") do
    cacertfile = certificate_authority_file(tls)
    script = Path.expand("support/tls_client.exs", __DIR__)

    with_sender_args(path, sender_args, fn sender, port ->
      with_child(
        "elixir",
        ["--erl", "+S 2:2", script, Integer.to_string(port), cacertfile],
        fn client, os_pid ->
          assert read_child_line(client) == "READY #{os_pid}"
          assert finish_child(sender) == expected_sender_output
          finish_child(client)
        end
      )
    end)
  end

  defp with_sender(path, callback), do: with_sender_args(path, [], callback)

  defp with_sender_args(path, args, callback) do
    script = Path.expand("support/phxp_sender.py", __DIR__)

    with_child("python3", [script | args], fn sender, os_pid ->
      expected_pid = Integer.to_string(os_pid)
      assert ["READY", ^expected_pid, port] = String.split(read_child_line(sender))
      port = String.to_integer(port)
      assert port in 1..65_535
      assert Port.command(sender, path <> "\n")
      callback.(sender, port)
    end)
  end

  defp open_fd_count(os_pid) do
    if :os.type() == {:unix, :linux} do
      length(File.ls!("/proc/#{os_pid}/fd"))
    else
      nil
    end
  end

  defp eventually(fun, attempts \\ 40)

  defp eventually(fun, 1), do: fun.()

  defp eventually(fun, attempts) do
    fun.()
  rescue
    ExUnit.AssertionError ->
      Process.sleep(25)
      eventually(fun, attempts - 1)
  end

  defp with_peer(cookie, callback) do
    assert {:ok, peer, peer_node} =
             :peer.start_link(%{
               name: :peer.random_name(~c"phxp-local-accept"),
               host: ~c"127.0.0.1",
               longnames: true,
               connection: :standard_io,
               args: [
                 ~c"+S",
                 ~c"2:2",
                 ~c"-setcookie",
                 String.to_charlist(cookie),
                 ~c"-kernel",
                 ~c"inet_dist_use_interface",
                 ~c"{127,0,0,1}"
               ],
               wait_boot: 5_000
             })

    try do
      refute :peer.call(peer, :os, :getpid, []) == String.to_charlist(System.pid())
      callback.(peer, peer_node)
    after
      assert :ok = :peer.stop(peer)
    end
  end

  defp with_child(executable, arguments, callback) do
    executable =
      System.find_executable(executable) || flunk("missing fixture tool: #{executable}")

    child =
      Port.open({:spawn_executable, executable}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:line, 4_096},
        args: arguments
      ])

    {:os_pid, os_pid} = Port.info(child, :os_pid)

    try do
      refute Integer.to_string(os_pid) == System.pid(),
             "the fixture must run outside the receiving BEAM VM"

      callback.(child, os_pid)
    after
      case Port.info(child, :os_pid) do
        nil ->
          :ok

        {:os_pid, ^os_pid} ->
          {output, status} =
            System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)

          # The child may have exited just before kill; its exit notification
          # is the cleanup proof in either case, not kill's status alone.
          assert_receive {^child, {:exit_status, _}},
                         5_000,
                         "fixture #{os_pid} was not reaped (kill status #{status}): #{output}"
      end
    end
  end

  defp read_child_line(child) do
    receive do
      {^child, {:data, {:eol, line}}} ->
        line

      {^child, event} ->
        flunk("fixture did not report readiness: #{inspect(event)}")
    after
      10_000 -> flunk("fixture startup timed out")
    end
  end

  defp finish_child(child) do
    {output, status} = collect_child(child, System.monotonic_time(:millisecond) + 15_000, "")
    assert status == 0, "fixture exited with status #{status}:\n#{output}"
    output
  end

  defp collect_child(child, deadline, output) do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    receive do
      {^child, {:data, {ending, data}}} when ending in [:eol, :noeol] ->
        output = output <> data <> if(ending == :eol, do: "\n", else: "")
        assert byte_size(output) <= 65_536, "fixture output exceeded 64 KiB"
        collect_child(child, deadline, output)

      {^child, {:exit_status, status}} ->
        {output, status}
    after
      remaining -> flunk("fixture completion timed out:\n#{output}")
    end
  end

  defp certificate_authority_file(tls) do
    path = Path.join(temporary_directory(), "ca.pem")

    File.write!(
      path,
      Enum.map_join(Keyword.fetch!(tls, :cacerts), fn certificate ->
        :public_key.pem_encode([{:Certificate, certificate, :not_encrypted}])
      end)
    )

    path
  end

  defp temporary_directory do
    path = Path.join("/tmp", "phxp-#{:os.getpid()}-#{System.unique_integer([:positive])}")
    File.mkdir!(path)
    File.chmod!(path, 0o700)
    on_exit(fn -> File.rm_rf!(path) end)
    path
  end
end
