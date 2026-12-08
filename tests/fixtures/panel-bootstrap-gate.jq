def structure_ok:
  (type == "object")
  and ((.admins | type) == "array") and ((.users | type) == "array") and ((.ip_lists | type) == "array")
  and ((.admins | length) > 0) and ((.ip_lists | length) > 0)
  and ([.admins[] | ((type == "object") and has("username") and has("password"))] | all)
  and ([.users[] | ((type == "object") and has("username") and has("home_dir") and has("permissions"))] | all)
  and ([.ip_lists[] | ((type == "object") and has("ipornet") and (.type == 1) and (.mode == 1))] | all);
# A byte-order mark passes jq and stops the loader of the service:
# the service would then stay healthy on its previous database.
if ($raw | startswith("\uFEFF")) then "byte-order-mark" elif structure_ok then (

    def ipv4:
      test("\\A(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}\\z")
      and (split(".") | all(.[]; tonumber <= 255));
    def hextets:
      if . == "" then [] else split(":") end;
    def ipv6:
      (if contains(".") then
         split(":")
         | if (.[-1] | ipv4) then (.[0:-1] + ["0", "0"] | join(":")) else "!" end
       else . end)
      | split("::") as $parts
      | ($parts | map(hextets) | add) as $words
      | all($words[]; test("\\A[0-9A-Fa-f]{1,4}\\z"))
        and ((($parts | length) == 1 and ($words | length) == 8)
          or (($parts | length) == 2 and ($words | length) < 8));
    # The address as eight groups: :: expanded, an IPv4 tail standing
    # in as two zero groups (enough for the mapped check).
    def groups:
      (if contains(".") then
         split(":")
         | if (.[-1] | ipv4) then (.[0:-1] + ["0", "0"] | join(":")) else "!" end
       else . end)
      | split("::") as $parts
      | ($parts | map(hextets) | add) as $words
      | if ($parts | length) == 2
        then (($parts[0] | hextets) + ([range(8 - ($words | length)) | "0"]) + ($parts[1] | hextets))
        else $words end;
    def ipv4_mapped:
      (length == 8)
      and all(.[0:5][]; test("\\A(?:0|00|000|0000)\\z"))
      and ((.[5] // "") | test("\\A[fF]{4}\\z"));
    # A zero-length prefix covers the entire address family after masking.
    # An IPv4-mapped address (five zero groups, then ffff) is normalized
    # to IPv4 by the service (::ffff:0:0/96 becomes 0.0.0.0/0): refused
    # in every spelling, compressed or expanded.
    def ip_violation:
      if type != "string" then "ip-type"
      else split("/") as $parts
        | ($parts[0] // "") as $address
        | ($address | contains(":")) as $v6
        | if (($parts | length) > 2)
             or (if $v6 then ($address | ipv6 | not) else ($address | ipv4 | not) end)
          then "ip-form"
          elif $v6 and ($address | groups | ipv4_mapped) then "ip-mapped"
          elif ($parts | length) == 1 then empty
          elif ($parts[1] | test("\\A(?:0|[1-9][0-9]{0,2})\\z") | not) then "ip-form"
          elif $parts[1] == "0" then "wildcard"
          elif ($parts[1] | tonumber) > (if $v6 then 128 else 32 end) then "ip-form"
          else empty end
      end;
    [
      (if ([keys_unsorted[] | select(. as $key | ["admins", "users", "ip_lists", "version"] | index($key) | not)] | length) > 0
       then "top-level" else empty end),
    # The service decodes JSON keys case-insensitively and folds
    # non-ASCII letters, the gate matches them exactly: a key in
    # another spelling (Users, a long-s spelling of permissions)
    # would slip past every check below. Only lowercase ASCII
    # letters, digits and the underscore are accepted. The key / is
    # exempt wherever it appears: it names the permissions of a path,
    # and elsewhere the service ignores it as an unknown field.
    (if ([.. | objects | keys[] | select(. != "/" and (test("^[a-z0-9_]+$") | not))] | length) > 0 then "keys" else empty end),
      ((.users // []) | to_entries[] | .key as $index | .value as $user |
        (if $user.home_dir != "/export" then "home-dir:\($index)" else empty end),
        (if ($user | has("virtual_folders")) and ($user.virtual_folders != null) then
           if ($user.virtual_folders | type) == "array" then
             if ($user.virtual_folders | length) > 0 then "virtual-folders:\($index)" else empty end
           else "virtual-folders:\($index)" end
         else empty end),
        (if ($user | has("filesystem")) and ($user.filesystem != null) then "filesystem:\($index)" else empty end),
        # Existing groups can supply a filesystem or virtual folders even when
        # this file contains no top-level group definitions.
        (if $user.groups == null or $user.groups == [] then empty else "groups:\($index)" end),
        (if ($user.permissions | type) != "object" then "permissions:\($index)"
         elif ($user.permissions | keys) != ["/"] then "permissions:\($index)"
         elif ($user.permissions["/"] | type) != "array" then "permissions:\($index)"
         elif ([$user.permissions["/"][] | . as $permission
                | select(($permission | type) != "string" or (["create_symlinks", "chmod", "chown", "*"] | index($permission)))] | length) > 0
         then "forbidden-permission:\($index)" else empty end)),
      ((.ip_lists // []) | to_entries[] | .key as $index |
        (.value.ipornet | ip_violation) + ":\($index)")
    ] | if length == 0 then "OK" else .[] end) else "structure" end
