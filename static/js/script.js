function getCsrfToken() {
  return document.cookie.split(';')
    .map(c => c.trim())
    .find(c => c.startsWith('csrf_token='))
    ?.split('=')[1] || '';
}

/**
 * Escape a string for safe insertion into HTML context.
 */
function escapeHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Escape a string for safe insertion into a Cypher double-quoted string literal.
 */
function escapeCypher(str) {
  if (str == null) return '';
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/'/g, "\\'");
}

/*
graphNodeId
Cytoscape element id of a Neo4j node (identity is a 64-bit neo4j Integer).
*/
function graphNodeId(identity) {
  return "n" + identity.toString();
}

/*
edgeMergeKey
Event relationships of the same user-host pair are drawn as one edge (counts summed across dates)
when these properties match. SubStatus separates wrong password from unknown user (spraying vs
enumeration); for 4648 the target server and the account that used the credentials matter.
*/
function edgeMergeKey(props) {
  var key = [props.id, props.logintype, props.status, props.authname, props.substatus || "-"];
  if (parseInt(props.id) == 4648) {
    key.push(props.servicename || "-", props.subject || "-");
  }
  return key.join("|");
}

function buildGraph(graph, path, root) {
  var objidList = []
  var darkSwitch = document.getElementById("darkSwitch").checked;

  if (darkSwitch) {
    ncolor_sys = "#FF5917"
    nbcolor_sys = "#000000"
    nfcolor_sys = "#FF5917"
    ncolor_user = "#5D86FF"
    nbcolor_user = "#000000"
    nfcolor_user = "#5D86FF"
    ncolor_chenge = "#B59658"
    nfcolor_root = "#ADADAD"
    ncolor_host = "#44D37E"
    nbcolor_host = "#000000"
    nfcolor_host = "#44D37E"
    ncolor_domain = "#9573FF"
    nbcolor_domain = "#000000"
    nfcolor_domain = "#9573FF"
    ncolor_id = "#F9D46B"
    nbcolor_id = "#000000"
    nfcolor_id = "#F9D46B"
    edge_color = "#007b7d"
    ecolor = "#FAFAFA"
  } else {
    ncolor_sys = "#ff0000"
    nbcolor_sys = "#ffc0cb"
    nfcolor_sys = "#ff69b4"
    ncolor_user = "#0000cd"
    nbcolor_user = "#cee1ff"
    nfcolor_user = "#6da0f2"
    ncolor_chenge = "#404040"
    nfcolor_root = "#404040"
    ncolor_host = "#2e8b57"
    nbcolor_host = "#98fb98"
    nfcolor_host = "#3cb371"
    ncolor_domain = "#8b2e86"
    nbcolor_domain = "#fa98ef"
    nfcolor_domain = "#b23aa2"
    ncolor_id = "#8b6f2e"
    nbcolor_id = "#f9d897"
    nfcolor_id = "#b28539"
    edge_color = "#CCCCCC"
    ecolor = "#333333"
  }

  for (idx in path) {
    // OPTIONAL MATCH returns null for a user without relationships in the range
    if (!path[idx]) {
      continue;
    }
    // Nodes and relationships have separate id sequences in Neo4j: "+100" / "+1000" offsets made
    // node N and relationship N-900 share an element id, and one of them disappeared from the view.
    var isNode = (path[idx].labels !== undefined);
    if (isNode) {
      objid = graphNodeId(path[idx].identity);
    } else {
      objid = "r" + path[idx].identity.toString();
    }
    // Node
    if (isNode) {
      var ndupflg = false;
      for (nidx in graph.nodes) {
        if (graph.nodes[nidx].data.objid == objid) {
          ndupflg = true;
        }
      }
      if (ndupflg) {
        continue;
      }
      nprivilege = "";
      nsub = "";
      ncategory = "";
      nuser = "";
      var rmode = document.getElementById("rankMode").checked;
      if (rmode) {
        nwidth = path[idx].properties.rank * 80 + 20
        nheight = path[idx].properties.rank * 80 + 20
      } else {
        nwidth = "25"
        nheight = "25"
      }
      if (path[idx].labels[0] == "Username") {
        nname = path[idx].properties.user
        nfsize = "10"
        nshape = "ellipse"
        ntype = "User"
        if (path[idx].properties.rights == "system") {
          ncolor = ncolor_sys
          nbcolor = nbcolor_sys
          nfcolor = nfcolor_sys
          nprivilege = "SYSTEM"
        } else {
          ncolor = ncolor_user
          nbcolor = nbcolor_user
          nfcolor = nfcolor_user
          nprivilege = "Normal"
        }
        if (path[idx].properties.status != "-") {
          ncolor = ncolor_chenge
          nshape = "octagon"
        }
        if (root == path[idx].properties.user) {
          nfcolor = nfcolor_root
        }
      }
      if (path[idx].labels[0] == "IPAddress") {
        nname = path[idx].properties.IP
        nshape = "diamond"
        nwidth = "25"
        nheight = "25"
        nfsize = "8"
        ncolor = ncolor_host
        nbcolor = nbcolor_host
        nfcolor = nfcolor_host
        ntype = "Host"
        if (root == path[idx].properties.IP) {
          nfcolor = nfcolor_root
        }
      }
      if (path[idx].labels[0] == "Domain") {
        nname = path[idx].properties.domain
        nshape = "rectangle"
        nwidth = "25"
        nheight = "25"
        nfsize = "10"
        ncolor = ncolor_domain
        nbcolor = nbcolor_domain
        nfcolor = nfcolor_domain
        ntype = "Domain"
      }
      if (path[idx].labels[0] == "ID") {
        nname = path[idx].properties.changetime
        nuser = path[idx].properties.user
        nsub = path[idx].properties.sub
        ncategory = path[idx].properties.category
        nshape = "hexagon"
        nwidth = "25"
        nheight = "25"
        nfsize = "10"
        ncolor = ncolor_id
        nbcolor = nbcolor_id
        nfcolor = nfcolor_id
        ntype = "Policy"
      }
      graph.nodes.push({
        "data": {
          "id": objid,
          "objid": objid,
          "nlabel": nname,
          "ncolor": ncolor,
          "nbcolor": nbcolor,
          "nfcolor": nfcolor,
          "nwidth": nwidth,
          "nheight": nheight,
          "nfsize": nfsize,
          "nshape": nshape,
          "label": path[idx].labels[0],
          "nprivilege": nprivilege,
          "ntype": ntype,
          "nsid": path[idx].properties.sid,
          "nstatus": path[idx].properties.status,
          "nhostname": path[idx].properties.hostname,
          "nrank": path[idx].properties.rank,
          "nsub": nsub,
          "ncategory": ncategory,
          "nuser": nuser
        }
      });
    } else {
      // Relationship. Each record is passed in a separate call and every relationship comes back in
      // both orientations, so the "already drawn" check must span calls (kept on the graph object);
      // otherwise the second orientation would add its count again to the merged edge.
      if (!graph.relIds) {
        // non-enumerable: the graph object is handed to Cytoscape as {nodes, edges}
        Object.defineProperty(graph, "relIds", { value: {}, enumerable: false, writable: true });
      }
      if (objidList.indexOf(objid) >= 0 || graph.relIds[objid]) {
        continue;
      } else {
        objidList.push(objid)
        graph.relIds[objid] = true;
      }

      // Source/target come from the relationship itself. The queries match (user)-[event]-(ip)
      // without direction, so each relationship is returned in both orientations; taking them from
      // the position in the path split the same user-host pair into two edges with partial counts.
      var sourceid = graphNodeId(path[idx].start);
      var targetid = graphNodeId(path[idx].end);

      if (path[idx].type == "Event") {
        var label_count = document.getElementById("label-count").checked;
        var label_type = document.getElementById("label-type").checked;
        var label_authname = document.getElementById("label-authname").checked;
        var props = path[idx].properties;
        var mergeKey = edgeMergeKey(props);

        var filterdArray = $.grep(graph.edges,
          function(elem, index, array) {
            return (!(elem.data.source == sourceid && elem.data.target == targetid && elem.data.label == path[idx].type &&
              elem.data.mergekey == mergeKey));
          }
        );
        var matchArray = $.grep(graph.edges,
          function(elem, index, array) {
            return (elem.data.source == sourceid && elem.data.target == targetid && elem.data.label == path[idx].type &&
              elem.data.mergekey == mergeKey);
          }
        );
        var ecount = parseInt(path[idx].properties.count)
        if (Object.keys(matchArray).length) {
          ecount = ecount + parseInt(matchArray[0].data.count)
        }
        graph.edges = filterdArray
        var ename = path[idx].properties.id;
        if (label_count) {
          ename += " : " + ecount;
        }
        if (label_type) {
          ename += " : " + path[idx].properties.logintype;
        }
        if (label_authname) {
          ename += " : " + path[idx].properties.authname;
        }
        graph.edges.push({
          "data": {
            "id": objid,
            "source": sourceid,
            "target": targetid,
            "objid": objid,
            "elabel": ename,
            "label": path[idx].type,
            "distance": 5,
            "ntype": "edge",
            "eid": parseInt(path[idx].properties.id),
            "count": ecount,
            "logontype": String(path[idx].properties.logintype),
            "status": path[idx].properties.status,
            "authname": path[idx].properties.authname,
            "substatus": props.substatus || "-",
            "servicename": props.servicename || "-",
            "subject": props.subject || "-",
            "mergekey": mergeKey,
            "edge_color": edge_color,
            "ecolor": ecolor
          }
        });
      } else {
        graph.edges.push({
          "data": {
            "id": objid,
            "source": sourceid,
            "target": targetid,
            "objid": objid,
            "label": path[idx].type,
            "distance": 5,
            "ntype": "edge",
          }
        });
      }
    }
  }
  return (graph);
}

function drawGraph(graph, rootNode) {
  var flagGrid = document.getElementById("modeGrid").checked;
  var flagCose = document.getElementById("modeCose").checked;
  var flagCircle = document.getElementById("modeCircle").checked;
  var flagTree = document.getElementById("modeTree").checked;
  var flagMode = "";
  if (flagGrid) {
    flagMode = "grid";
  }
  if (flagCose) {
    flagMode = "cose";
  }
  if (flagCircle) {
    flagMode = "circle";
  }
  if (flagTree) {
    flagMode = "breadthfirst";
  }
  cy = cytoscape({
    container: document.getElementById("cy"),
    boxSelectionEnabled: false,
    style: cytoscape.stylesheet()
      .selector('node').css({
        "content": "data(nlabel)",
        "width": "data(nwidth)",
        "height": "data(nheight)",
        "color": "data(ncolor)",
        "font-size": "data(nfsize)",
        "background-color": "data(nbcolor)",
        "border-color": "data(nfcolor)",
        "border-style": "solid",
        "border-width": 3,
        "text-valign": "center",
        "text-outline-width": 1,
        "text-outline-color": "data(nbcolor)",
        "shape": "data(nshape)"
      })
      .selector(':selected').css({
        "border-width": 4,
        "border-color": "#404040"
      })
      .selector('edge').css({
        "content": "data(elabel)",
        "font-size": "8",
        "curve-style": "bezier",
        "target-arrow-shape": "triangle",
        "width": 2,
        "line-color": "data(edge_color)",
        "target-arrow-color": "data(edge_color)",
        "color": "data(ecolor)",
      })
      .selector('.highlighted').css({
        "background-color": "#61bffc",
        "line-color": "#61bfcc",
        "transition-property": "background-color, line-color, target-arrow-color",
        "transition-duration": "0.5s"
      }),
    elements: graph,
    layout: {
      name: flagMode,
      roots: rootNode,
      animate: true,
      padding: 10
    }
  });
  cy.on("layoutstop", function() {
    loading.classList.add("loaded");
  });
  cy.nodes().forEach(function(ele) {
    ele.qtip({
      content: {
        title: "<b>Node Details</b>",
        text: qtipNode(ele)
      },
      style: {
        classes: "qtip-bootstrap"
      },
      position: {
        my: "top center",
        at: "bottom center",
        target: ele
      }
    });
  });
  cy.edges().forEach(function(ele) {
    ele.qtip({
      content: {
        title: "<b>Details</b>",
        text: qtipEdge(ele)
      },
      style: {
        classes: "qtip-bootstrap"
      },
      position: {
        my: "top center",
        at: "bottom center",
        target: ele
      }
    });
  });
}

/*
qtipNode
This function generate the description text for each node.
*/
function qtipNode(ndata) {
  var label = escapeHtml(ndata._private.data["nlabel"]);
  var ntype = escapeHtml(ndata._private.data["ntype"]);
  var qtext = 'Name: ' + label;
  if (ndata._private.data["ntype"] == "User") {
    qtext += '<br>Privilege: ' + escapeHtml(ndata._private.data["nprivilege"]);
    qtext += '<br>SID: ' + escapeHtml(ndata._private.data["nsid"]);
    qtext += '<br>Status: ' + escapeHtml(ndata._private.data["nstatus"]);
  } else if (ndata._private.data["ntype"] == "Host") {
    qtext += '<br>IP or Hostname: ' + escapeHtml(ndata._private.data["nhostname"]);
  } else if (ndata._private.data["ntype"] == "Policy") {
    qtext = "";
    qtext += 'Date: ' + label;
    qtext += '<br>Category: ' + escapeHtml(ndata._private.data["ncategory"]);
    qtext += '<br>Subcategory: ' + escapeHtml(ndata._private.data["nsub"]);
    qtext += '<br>Changed by: ' + escapeHtml(ndata._private.data["nuser"] || "-");
  }
  if (ndata._private.data["ntype"] != "Policy") {
    qtext += '<br><button type="button" class="btn btn-primary btn-xs" data-search-label="' + label + '" data-search-type="' + ntype + '" onclick="createRankQuery(this.dataset.searchLabel, this.dataset.searchType)">search</button>';
  }
  return qtext;
}

/*
qtipEdge
This function generate the description text for each edge.
*/
function qtipEdge(ndata) {
  var qtext = "";
  if (ndata._private.data["label"] == "Event") {
    if (ndata._private.data["eid"] == 4624) {
      qtext = "<b>Successful logon</b><br>";
    }
    if (ndata._private.data["eid"] == 4625) {
      qtext = "<b>Logon failure</b><br>";
    }
    if (ndata._private.data["eid"] == 4768) {
      qtext = "<b>Kerberos Authentication (TGT Request)</b><br>";
    }
    if (ndata._private.data["eid"] == 4769) {
      qtext = "<b>Kerberos Service Ticket (ST Request)</b><br>";
    }
    if (ndata._private.data["eid"] == 4776) {
      qtext = "<b>NTLM Authentication</b><br>";
    }
    if (ndata._private.data["eid"] == 4771) {
      qtext = "<b>Kerberos pre-authentication failed</b><br>";
    }
    if (ndata._private.data["eid"] == 4648) {
      qtext = "<b>Logon with explicit credentials</b><br>";
    }
    // values come from the imported logs: escape them
    qtext += "Count: " + escapeHtml(ndata._private.data["count"]);
    qtext += "<br>Logon Type: " + escapeHtml(ndata._private.data["logontype"]);
    qtext += "<br>AuthName: " + escapeHtml(ndata._private.data["authname"]);
    qtext += "<br>Status: " + escapeHtml(ndata._private.data["status"]);
    if (ndata._private.data["substatus"] && ndata._private.data["substatus"] != "-") {
      qtext += "<br>SubStatus: " + escapeHtml(ndata._private.data["substatus"]);
    }
    if (ndata._private.data["eid"] == 4648) {
      qtext += "<br>Target server: " + escapeHtml(ndata._private.data["servicename"]);
      qtext += "<br>Used by: " + escapeHtml(ndata._private.data["subject"]);
    }
  } else if (ndata._private.data["label"] == "Group") {
    qtext = "Domain group";
  } else {
    qtext = "Audit policy change";
  }
  return qtext;
}

/*
createAllQuery
This function execute neo4j query and show all users in specific time period with graph.
The result is filtered by Event ID selected in the check box.
*/
function createAllQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  eidStr = eidStr.slice(4);
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createSystemQuery
This function execute neo4j query and show all system privilege users in specific time period  with graph.
The result is filtered by Event ID selected in the check box.
*/
function createSystemQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE user.rights = "system" ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createRDPQuery
This function execute neo4j query and show RDP logon users in specific time period with graph.
The result is filtered by Event ID selected in the check box.
*/
function createRDPQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE event.logintype = 10 ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createNetQuery
This function execute neo4j query and show users who logon via network in specific time period with graph.
The result is filtered by Event ID selected in the check box.
*/
function createNetQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE event.logintype = 3 ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createBatchQuery
This function execute neo4j query and show users who logon by batch script in specific time period with graph.
The result is filtered by Event ID selected in the check box.
*/
function createBatchQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE event.logintype = 4 ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createServiceQuery
This function execute neo4j query and show users who logon from windows service in specific time period with graph.
The result is filtered by Event ID selected in the check box.
*/
function createServiceQuery() {
  var eidStr = getQueryID();
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE event.logintype = 5 ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
create14068Query
This function execute neo4j query and show users who attempted to exploit MS14-068 in specific time period with graph.
*/
function create14068Query() {
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE toLower(event.status) =~ "0x0*f" AND event.id = 4769 ' + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createFailQuery
This function execute neo4j query and show users who failed to logon in specific time period with graph.
*/
function createFailQuery() {
  var dateStr = getDateRange();
  // 4625 plus Kerberos pre-auth failures (4771) and failed TGT / NTLM validation (4768/4776 with a
  // non-zero status): password spraying over Kerberos or NTLM does not produce 4625 on the DC.
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE (event.id = 4625 OR event.id = 4771 OR ' +
    '(event.id IN [4768, 4776] AND NOT event.status IN ["0x0", "-"])) ' + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
createNTLMQuery
This function execute neo4j query and show users who login with NTLM authentication in specific time period with graph.
*/
function createNTLMQuery() {
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user)-[event:Event]-(ip) WHERE event.id = 4624 and event.authname = "NTLM" and event.logintype = 3 ' + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
adddelUserQuery
This function execute neo4j query and show users who had be created or deleted in specific time period with graph.
*/
function adddelUsersQuery() {
  var dateStr = getDateRange();
  // The status conditions are grouped: "A OR B OR C OR D AND date" applied the time range to the
  // last condition only. OPTIONAL MATCH keeps accounts that were created or added to a group but
  // never logged on (T1136 / T1098), which have no Event relationship.
  var queryStr = 'MATCH (user:Username) WHERE (user.status =~ ".*Created.*" OR user.status =~ ".*Deleted.*" OR ' +
    'user.status =~ ".*RemoveGroup.*" OR user.status =~ ".*AddGroup.*") ' +
    'OPTIONAL MATCH (user)-[event:Event]-(ip) WHERE ' + dateStr.slice(5) + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
dcsQuery
This function execute neo4j query and show users who executed DCSync or DCShadow in specific time period with graph.
*/
function dcsQuery() {
  var dateStr = getDateRange();
  var queryStr = 'MATCH (user:Username) WHERE (user.status =~ ".*DCSync.*" OR user.status =~ ".*DCShadow.*") ' +
    'OPTIONAL MATCH (user)-[event:Event]-(ip) WHERE ' + dateStr.slice(5) + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
dcsQuery
This function execute neo4j query and show users who executed DCSync or DCShadow in specific time period with graph.
*/
function createDomainQuery() {
  var queryStr = 'MATCH (user)-[event:Group]-(ip) RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

/*
policyQuery
This function execute neo4j query and show users who changed the audit policy in specific time period with graph.
*/
function policyQuery() {
  var dateStr = getDateRange();
  dateStr = dateStr.slice(5);
  queryStr = 'MATCH (user)-[event:Policy]-(ip) WHERE ' + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, "noRoot");
}

function createRankQuery(setStr, qType) {
  var safeStr = escapeCypher(setStr);
  var dateStr = getDateRange();
  if (qType == "User") {
    whereStr = 'user.user = "' + safeStr + '" ';
  }
  if (qType == "Host") {
    whereStr = 'ip.IP = "' + safeStr + '" ';
  }

  if (qType != "Domain") {
    eidStr = getQueryID();
    queryStr = 'MATCH (user)-[event:Event]-(ip)  WHERE (' + whereStr + ') ' + eidStr + dateStr + ' RETURN user, event, ip';
  } else {
    queryStr = 'MATCH (user)-[event:Group]-(ip) WHERE toUpper(user.domain) = toUpper("' + safeStr + '") RETURN user, event, ip'
  }
  //console.log(queryStr);
  executeQuery(queryStr, setStr);
}

/*
getQueryID
This function generate the neo4j query strings to filter Windows Event ID and ID count.
*/
function getQueryID() {
  // 4771 and 4648 are graph relationships since they are needed for hunting (Kerberos spraying,
  // explicit-credential lateral movement). A checkbox missing from a page counts as checked.
  var ids = [4624, 4625, 4768, 4769, 4776, 4771, 4648];
  var countInt = parseInt(document.getElementById("count-input").value, 10) || 0;
  var selected = [];
  for (var i = 0; i < ids.length; i++) {
    var box = document.getElementById("id" + ids[i]);
    if (!box || box.checked) {
      selected.push("event.id = " + ids[i]);
    }
  }
  if (!selected.length) {
    selected.push("false");
  }
  var eidStr = "AND (" + selected.join(" OR ") + ")";
  eidStr = eidStr + " AND event.count > " + countInt;

  return eidStr;
}

/*
getDateRange
This function generates a neo4j query strings to filter events in specific time period.
*/
function getDateRange() {
  var fromDate = wallClockEpoch(document.getElementById("from-date").value);
  var toDate = wallClockEpoch(document.getElementById("to-date").value);
  var dateStr = " AND (event.date >= " + fromDate + " AND event.date <= " + toDate + ")";

  return dateStr;
}

/*
createQuery
This function generates a neo4j query strings from search box and execute the query.
*/
function createQuery() {
  var selectVal = document.getElementById("InputSelect").value;
  var setStr = document.getElementById("query-input").value;
  var safeStr = escapeCypher(setStr);
  var dateStr = getDateRange();

  whereStr = searchCondition(selectVal, safeStr);

  for (i = 1; i <= Math.min(currentNumber, 10); i++) {
    var inputI = document.getElementById("query-input" + i);
    if (inputI && inputI.value) {
      // only OR / AND are accepted from the select
      ruleStr = (document.getElementById("InputRule" + i).value == "AND") ? "AND" : "OR";
      var safeInputI = escapeCypher(inputI.value);
      whereStr += ruleStr + ' ' + searchCondition(document.getElementById("InputSelect" + i).value, safeInputI);
    }
  }

  eidStr = getQueryID()
  queryStr = 'MATCH (user)-[event:Event]-(ip)  WHERE (' + whereStr + ') ' + eidStr + dateStr + ' RETURN user, event, ip';
  //console.log(queryStr);
  executeQuery(queryStr, setStr);
}

/*
searchCondition
Cypher condition for one search row. A host node merged from an IP keeps the workstation name in IP
and its address(es) in hostname; an IP-only node has the address in both, and a reused IP lists its
names in hostname. Searching both properties finds a host by name or by address in every case
(the first row and the additional rows used opposite properties).
*/
function searchCondition(selectVal, safeStr) {
  if (selectVal == "Username") {
    return 'user.user CONTAINS "' + safeStr + '" ';
  }
  return '(ip.IP CONTAINS "' + safeStr + '" OR ip.hostname CONTAINS "' + safeStr + '") ';
}

/*
searchPath
This function execute a neo4j query strings to search the shortest path to system privilege in specific time period.
*/
function searchPath() {
  var setStr = document.getElementById("query-input").value;
  var safeStr = escapeCypher(setStr);
  var dateStr = getDateRange();
  dateStr = dateStr.slice(5);

  // from <> to: shortestPath() fails when the searched user is itself a system user
  queryStr = 'MATCH (from:Username { user:"' + safeStr + '" }), (to:Username { rights:"system"}) WHERE from <> to \
              MATCH p = shortestPath((from)-[:Event*]-(to)) \
              WITH p \
              MATCH (user:Username) WHERE user IN nodes(p) \
              MATCH (ip:IPAddress) WHERE ip IN nodes(p) \
              MATCH (user)-[event]-(ip) WHERE ' + dateStr + ' \
              RETURN user, ip, event'

  //console.log(queryStr);
  executeQuery(queryStr, setStr);
}

/*
sendQuery
This function sends the query to neo4j.
If the query success, this function build the graph and draw it from the neo4j query result.
*/
function sendQuery(queryStr, root) {
  var graph = {
    "nodes": [],
    "edges": []
  };

  var loading = document.getElementById('loading');
  loading.classList.remove('loaded');

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        //console.log(record.get('user'), record.get('event'), record.get('ip'));
        graph = buildGraph(graph, [record.get("user"), record.get("event"), record.get("ip")], root);
      },
      onCompleted: function() {
        session.close();
        if (graph.nodes.length == 0) {
          searchError();
          loading.classList.add("loaded");
        } else {
          //console.log(graph);
          if (root == "noRoot") {
            rootNode = graph.nodes[0].data.id;
          } else {
            for (var i = 0; i < graph.nodes.length; i++) {
              if (graph.nodes[i].data.nlabel == root) {
                rootNode = graph.nodes[i].data.id;
              }
            }
          }
          drawGraph(graph, rootNode);
          
          // Trigger AI Analysis
          if (typeof aiAssistant !== 'undefined' && aiAssistant && aiAssistant.isEnabled) {
            const queryType = getQueryTypeFromString(queryStr);
            aiAssistant.analyzeQueryResults(queryType, queryStr, graph);
          }
        }
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

/*
executeQuery
This function executes the neo4j query.
*/
function executeQuery(queryStr, root) {
  var countStr = queryStr.replace("user, event, ip", "COUNT(event)");

  var session = driver.session({database: caseName});
  session.run(countStr)
    .subscribe({
      onNext: function(record) {
        recordCount = record._fields[0].low;
      },
      onCompleted: function() {
        session.close();
        if (recordCount > 3000) {
          setqueryStr = queryStr;
          var warningMessage = new bootstrap.Modal(document.getElementById('warningMessage'), {
            keyboard: false
          })
          warningMessage.show();
        } else {
          sendQuery(queryStr, root);
        }
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

/*
diffQuery
This function compare 2 days events from neo4j.
If the query success, this function build the graph and draw it from the neo4j query result.
*/
function diffQuery() {
  var graph1 = {
    "nodes": [],
    "edges": []
  };

  root = "noRoot"
  var date1st = wallClockEpoch(document.getElementById("from-day").value);

  // "<" end: with "<=" the next day's 00:00 hour was counted in both days
  queryStr1st = 'MATCH (user)-[event:Event]-(ip)  WHERE event.date >= ' + date1st + ' AND event.date < ' + (date1st + 86400) + ' RETURN user, event, ip';

  var session = driver.session({database: caseName});
  session.run(queryStr1st)
    .subscribe({
      onNext: function(record) {
        //console.log(record.get('user'), record.get('event'), record.get('ip'));
        graph1 = buildGraph(graph1, [record.get("user"), record.get("event"), record.get("ip")], root);
      },
      onCompleted: function() {
        session.close();
        if (graph1.nodes.length == 0) {
          searchError();
        } else {
          diffNext(graph1);
        }
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

function diffNext(graph1) {
  var graph2 = {
    "nodes": [],
    "edges": []
  };

  root = "noRoot"
  var date2nd = wallClockEpoch(document.getElementById("to-day").value);

  queryStr2nd = 'MATCH (user)-[event:Event]-(ip)  WHERE event.date >= ' + date2nd + ' AND event.date < ' + (date2nd + 86400) + ' RETURN user, event, ip';

  var loading = document.getElementById('loading');
  loading.classList.remove('loaded');

  var session = driver.session({database: caseName});
  session.run(queryStr2nd)
    .subscribe({
      onNext: function(record) {
        //console.log(record.get('user'), record.get('event'), record.get('ip'));
        graph2 = buildGraph(graph2, [record.get("user"), record.get("event"), record.get("ip")], root);
      },
      onCompleted: function() {
        session.close();
        if (graph2.nodes.length == 0) {
          searchError();
          loading.classList.add("loaded");
        } else {
          graph2.edges = getArrayDiff(graph1, graph2);
          graph2.nodes = nodeConcat(graph1, graph2);
          if (graph2.edges.length > 0) {
            drawGraph(graph2, graph2.nodes[0].data.id);
          } else{
            searchError();
            loading.classList.add("loaded");
          }
        }
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

/*
getArrayDiff
Edges present on only one of the two days. An edge is the same connection when source, target,
relationship type and event ID match. findIndex() was given the target test as its "thisArg", so only
the source was compared: a new connection from a host that had any connection the other day was hidden.
*/
function edgeDiffKey(edge) {
  return [edge.data.source, edge.data.target, edge.data.label, edge.data.eid].join("|");
}

function getArrayDiff(arr1, arr2) {
  var keys1 = {};
  var keys2 = {};
  arr1.edges.forEach(function(e) { keys1[edgeDiffKey(e)] = true; });
  arr2.edges.forEach(function(e) { keys2[edgeDiffKey(e)] = true; });
  return arr1.edges.concat(arr2.edges).filter(function(e) {
    var key = edgeDiffKey(e);
    return !(keys1[key] && keys2[key]);
  });
}

/*
nodeConcat
Nodes referenced by the diff edges, once each (a node present on both days was added twice, and
Cytoscape rejects duplicate element ids).
*/
function nodeConcat(arr1, arr2) {
  var used = {};
  arr2.edges.forEach(function(e) { used[e.data.source] = true; used[e.data.target] = true; });
  var seen = {};
  return arr1.nodes.concat(arr2.nodes).filter(function(n) {
    if (!used[n.data.id] || seen[n.data.id]) {
      return false;
    }
    seen[n.data.id] = true;
    return true;
  });
}

var setqueryStr = "";

function contQuery() {
  sendQuery(setqueryStr, "noRoot");
}

function pruserBack() {
  rankpageUser -= 1;
  if (rankpageUser < 0) {
    rankpageUser = 0;
  }
  pagerankQuery(userqueryStr, "User", rankpageUser);
}

function pruserNext() {
  rankpageUser += 1;
  if (rankpageUser < 0) {
    rankpageUser = 0;
  }
  pagerankQuery(userqueryStr, "User", rankpageUser);
}

function prhostBack() {
  rankpageHost -= 1;
  if (rankpageHost < 0) {
    rankpageHost = 0;
  }
  pagerankQuery(ipqueryStr, "Host", rankpageHost);
}

function prhostNext() {
  rankpageHost += 1;
  if (rankpageHost < 0) {
    rankpageHost = 0;
  }
  pagerankQuery(ipqueryStr, "Host", rankpageHost);
}

function pagerankQuery(queryStr, dataType, currentPage) {
  var nodes = new Array();
  var html = '<div><table class="table table-hover"><thead class="table-light"><tr class="col-sm-2 col-md-2">\
              <th class="col-sm-1 col-md-1">Rank</th><th class="col-sm-1 col-md-1">' + dataType +
    '</th></tr></thead><tbody class="col-sm-2 col-md-2">';
  var startRunk = currentPage * 10;
  queryStr = queryStr + " SKIP " + startRunk + " LIMIT " + 10;

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        nodeData = record.get("node");
        if (dataType == "User") {
          nodes.push([nodeData.properties.user, nodeData.properties.rank]);
        }
        if (dataType == "Host") {
          nodes.push([nodeData.properties.IP, nodeData.properties.rank]);
        }
      },
      onCompleted: function() {
        session.close();
        for (i = 0; i < nodes.length; i++) {
          var safeNodeName = escapeHtml(nodes[i][0]);
          var safeDataType = escapeHtml(dataType);
          html += '<tr><td>' + (currentPage * 10 + i + 1) + '</td><td><a data-search-label="' + safeNodeName + '" data-search-type="' + safeDataType + '" onclick="createRankQuery(this.dataset.searchLabel, this.dataset.searchType)">' + safeNodeName + '</a></td></tr>';
        }
        html += '</tbody></table></div>';

        if (dataType == "User") {
          var rankElem = document.getElementById("rankUser");
        }
        if (dataType == "Host") {
          var rankElem = document.getElementById("rankHost");
        }
        rankElem.innerHTML = html;
      },
      onError: function(error) {
        console.log("Error: ", error);
      }
    });
}

/*
csvCell
One CSV field: quoted, and prefixed with ' when it starts with a formula character, since the
values come from the imported logs and the file is usually opened in a spreadsheet.
*/
function csvCell(value) {
  var v = (value === null || value === undefined) ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(v)) {
    v = "'" + v;
  }
  return '"' + v.replace(/"/g, '""') + '"';
}

function exportCSV() {
  var queryStr = 'MATCH (user:Username)-[event:Event]-(ip:IPAddress) RETURN user, ip, event';
  var events = new Array();

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        eventData = record.get("event");
        userData = record.get("user");
        ipData = record.get("ip");
        // date (hour of the event, wall clock of the -z time zone) and the hunting fields were missing
        var p = eventData.properties;
        var date = (p.date !== undefined && p.date !== null) ?
          new Date(Number(p.date) * 1000).toISOString().slice(0, 19).replace("T", " ") : "";
        events.push([date, userData.properties.user, ipData.properties.IP, ipData.properties.hostname,
          p.id, p.logintype, p.status, p.substatus, p.count, p.authname, p.servicename, p.subject
        ]);
      },
      onCompleted: function() {
        session.close();
        var rowData = "date,username,host,host_addresses,id,logontype,status,substatus,count,authname,servicename,subject\r\n";
        for (i = 0; i < events.length; i++) {
          rowData += events[i].map(csvCell).join(",") + "\r\n";
        }
        var downLoadLink = document.createElement("a");
        downLoadLink.download = "image.csv";
        downLoadLink.href = URL.createObjectURL(new Blob([rowData], {
          type: "application.csv"
        }));
        downLoadLink.dataset.downloadurl = ["application/csv", downLoadLink.download, downLoadLink.href].join(":");
        downLoadLink.click();
      },
      onError: function(error) {
        console.log("Error: ", error);
      }
    });
}

function exportJSON() {
  var jsonData = "data:application/json,";
  jsonData += encodeURIComponent(JSON.stringify(cy.json()));
  var exptag = document.getElementById('export-json');
  exptag.href = jsonData;
}

function exportPNG() {
  var png64 = cy.png();
  var exptag = document.getElementById('export-png');
  exptag.href = png64;
}

function exportJPEG() {
  var jpg64 = cy.png();
  var exptag = document.getElementById('export-jpeg');
  exptag.href = jpg64;
}

function downloadCSV(csvType) {
  var queryStr = 'MATCH (date:Date) MATCH (user:Username) RETURN date, user';
  var users = new Array();

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        nodeData = record.get("user");
        dateData = record.get("date");
        users.push([nodeData.properties.user, nodeData.properties.counts,
          nodeData.properties.counts4624, nodeData.properties.counts4625,
          nodeData.properties.counts4768, nodeData.properties.counts4769,
          nodeData.properties.counts4776
        ]);
        starttime = dateData.properties.start;
        endtime = dateData.properties.end;
      },
      onCompleted: function() {
        session.close();

        var startDate = parseWallClock(starttime);
        var rangeHours = Math.floor((parseWallClock(endtime).getTime() - parseWallClock(starttime).getTime()) / (1000 * 60 * 60)) + 1;
        var rawDate = "username,";
        if (csvType == "detail") {
          rawDate += "id,";
        }
        var countData = "";
        for (i = 0; i < rangeHours; i++) {
          rawDate += startDate.toISOString().slice(0, 19) + ",";
          startDate.setUTCHours(startDate.getUTCHours() + 1);
        }

        if (csvType == "summary") {
          for (i = 0; i < users.length; i++) {
            countData += users[i][0] + "," + users[i][1] + "\r\n";
          }
        } else if (csvType == "detail") {
          for (i = 0; i < users.length; i++) {
            countData += users[i][0];
            for (j = 2; j <= 6; j++) {
              if (j == 2) {
                countData += ",4624,";
              } else if (j == 3) {
                countData += ",4625,";
              } else if (j == 4) {
                countData += ",4768,";
              } else if (j == 5) {
                countData += ",4769,";
              } else if (j == 6) {
                countData += ",4776,";
              }
              countData += users[i][j] + "\r\n";
            }
          }
        }

        rawDate += "\r\n" + countData
        var downLoadLink = document.createElement("a");
        downLoadLink.download = "timeline.csv";
        downLoadLink.href = URL.createObjectURL(new Blob([rawDate], {
          type: "application.csv"
        }));
        downLoadLink.dataset.downloadurl = ["application/csv", downLoadLink.download, downLoadLink.href].join(":");
        downLoadLink.click();
      },
      onError: function(error) {
        console.log("Error: ", error);
      }
    });
}

function downloadSummary() {
  downloadCSV("summary");
}

function downloadDetail() {
  downloadCSV("detail");
}

function createTimeline(queryStr, tableType) {
  var users = new Array();
  var starttime = "";
  var endtime = "";
  var darkSwitch = document.getElementById("darkSwitch").checked;
  var weekTbl = new Array("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat");
  //var bgcolorTbl = new Array("#ff7f50", "#efefef", "#efefef", "#efefef", "#efefef", "#efefef", "#b0c4de");
  var bgcolorTbl = new Array("bgcolorSun", "bgcolorDay", "bgcolorDay", "bgcolorDay", "bgcolorDay", "bgcolorDay", "bgcolorSat");

  if (tableType == "all") {
    var span = 'rowspan = "4"';
  }
  if (tableType == "search") {
    var span = 'rowspan = "4" colspan="2"';
  }
  var html = '<div class="table-responsive"><table class="table table-hover table-bordered table-sm table-wrapper" style="background-color:#EEE;"><thead class="thread-light"><tr>\
                    <th ' + span + '>Username</th>';

  for (i = 0; i < chartArray.length; i++) {
    if (chartArray[i]) {
      chartArray[i].destroy();
    }
  }

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        dateData = record.get("date");
        nodeData = record.get("user");
        users.push([nodeData.properties.user, nodeData.properties.counts, nodeData.properties.detect, nodeData.properties.rights, nodeData.properties.counts4624,
          nodeData.properties.counts4625, nodeData.properties.counts4768, nodeData.properties.counts4769, nodeData.properties.counts4776
        ]);
        starttime = dateData.properties.start;
        endtime = dateData.properties.end;
      },
      onCompleted: function() {
        session.close();
        var startDate = parseWallClock(starttime);
        var rangeHours = Math.floor((parseWallClock(endtime).getTime() - parseWallClock(starttime).getTime()) / (1000 * 60 * 60)) + 1;
        var thisyear = startDate.getUTCFullYear();
        var thismonth = startDate.getUTCMonth();
        var thisday = startDate.getUTCDate();
        var thishour = startDate.getUTCHours();
        var thisdow = startDate.getUTCDay();
        var nextyear = null;
        var nrangeHours = 0;
        var weekd = 0;

        var normal_color = "bgcolornormal"
        var low_color = "bgcolorlow"
        var mid_color = "bgcolormid"
        var high_color = "bgcolorhigh"

        for (i = 1; i <= rangeHours; i++) {
          startDate.setUTCHours(startDate.getUTCHours() + 1);
          if (startDate.getUTCFullYear() != thisyear) {
            html += '<th colspan="' + (i - nrangeHours) + '">' + thisyear + '</th>';
            thisyear = startDate.getUTCFullYear();
            nrangeHours = i;
          }
        }
        html += '<th colspan="' + (rangeHours - nrangeHours) + '">' + thisyear + '</th></tr><tr>';

        nrangeHours = 0;
        startDate = parseWallClock(starttime);
        for (i = 1; i <= rangeHours; i++) {
          startDate.setUTCHours(startDate.getUTCHours() + 1);
          if (startDate.getUTCMonth() != thismonth) {
            html += '<th colspan="' + (i - nrangeHours) + '">' + (thismonth + 1) + '</th>';
            thismonth = startDate.getUTCMonth();
            nrangeHours = i;
          }
        }
        html += '<th colspan="' + (rangeHours - nrangeHours) + '">' + (thismonth + 1) + '</th></tr><tr>';

        nrangeHours = 0;
        startDate = parseWallClock(starttime);
        for (i = 1; i < rangeHours; i++) {
          startDate.setUTCHours(startDate.getUTCHours() + 1);
          if (startDate.getUTCDate() != thisday) {
            html += '<th class="' + bgcolorTbl[thisdow + weekd] + '" colspan="' + (i - nrangeHours) + '">' + thisday + '(' + weekTbl[thisdow + weekd] + ')</th>';
            if (thisdow + weekd >= 6) {
              thisdow = 0 - (weekd + 1);
            }
            thisday = startDate.getUTCDate();
            nrangeHours = i;
            weekd += 1;
          }
        }
        html += '<th class="' + bgcolorTbl[thisdow + weekd] + '" colspan="' + (rangeHours - nrangeHours) + '">' + thisday + '(' + weekTbl[thisdow + weekd] + ')</th></tr><tr>';

        for (i = 0; i < rangeHours; i++) {
          html += '<th>' + thishour + '</th>';
          thishour += 1;
          if (thishour >= 24) {
            thishour = 0;
          }
        }

        html += '</tr></thead><tbody>';

        if (tableType == "all") {
          for (i = 0; i < users.length; i++) {
            var safeUser = escapeHtml(users[i][0]);
            if (users[i][3] == "system") {
              html += '<tr><td><a data-username="' + safeUser + '" onclick="clickTimeline(this.dataset.username)"><font color="#ff7f50">' + safeUser + '</font></a></td>';
            } else {
              html += '<tr><td><a data-username="' + safeUser + '" onclick="clickTimeline(this.dataset.username)">' + safeUser + '</a></td>';
            }
            rowdata = users[i][1].split(",");
            alerts = users[i][2].split(",");
            for (j = 0; j < rowdata.length; j++) {
              if (alerts[j] > 17) {
                html += '<td class="' + high_color + '">' + rowdata[j].split(".")[0] + '</td>';
              } else if (alerts[j] > 16) {
                html += '<td class="' + mid_color + '">' + rowdata[j].split(".")[0] + '</td>';
              } else if (alerts[j] > 13) {
                html += '<td class="' + low_color + '">' + rowdata[j].split(".")[0] + '</td>';
              } else if (alerts[j] > 10) {
                html += '<td class="' + normal_color + '">' + rowdata[j].split(".")[0] + '</td>';
              } else {
                html += '<td>' + rowdata[j].split(".")[0] + '</td>';
              }
            }
            html += '</tr>';
          }
        }

        if (tableType == "search") {
          for (i = 0; i < users.length; i++) {
            var safeUserS = escapeHtml(users[i][0]);
            if (users[i][3] == "system") {
              html += '<tr><td rowspan = "5"><a data-username="' + safeUserS + '" onclick="clickTimeline(this.dataset.username)"><font color="#ff7f50">' + safeUserS + '</font></a></td>';
            } else {
              html += '<tr><td rowspan = "5"><a data-username="' + safeUserS + '" onclick="clickTimeline(this.dataset.username)">' + safeUserS + '</a></td>';
            }

            for (j = 4; j <= 8; j++) {
              rowdata = users[i][j].split(",");
              alerts = users[i][2].split(",");
              if (j == 4) {
                html += '<td>4624</td>';
              } else if (j == 5) {
                html += '<td>4625</td>';
              } else if (j == 6) {
                html += '<td>4768</td>';
              } else if (j == 7) {
                html += '<td>4769</td>';
              } else if (j == 8) {
                html += '<td>4776</td>';
              }
              for (k = 0; k < rowdata.length; k++) {
                if (alerts[k] > 17) {
                  html += '<td class="' + high_color + '">' + rowdata[k].split(".")[0] + '</td>';
                } else if (alerts[k] > 16) {
                  html += '<td class="' + mid_color + '">' + rowdata[k].split(".")[0] + '</td>';
                } else if (alerts[k] > 13) {
                  html += '<td class="' + low_color + '">' + rowdata[k].split(".")[0] + '</td>';
                } else if (alerts[k] > 10) {
                  html += '<td class="' + normal_color + '">' + rowdata[k].split(".")[0] + '</td>';
                } else {
                  html += '<td>' + rowdata[k].split(".")[0] + '</td>';
                }
              }
              html += '</tr>';
            }
          }
        }
        html += '</tbody></table></div>';

        var timelineElem = document.getElementById("cy");
        timelineElem.innerHTML = html;

        $(function() {
          $(".table.table-wrapper").floatThead({
            responsiveContainer: function($table) {
              return $table.closest(".table-responsive");
            }
          });
        });
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

var chartArray = new Array();

function createTimelineGraph(queryStr) {
  var users = new Array();
  var dates = new Array();
  var starttime = "";
  var endtime = "";

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        dateData = record.get("date");
        nodeData = record.get("user");
        users.push([nodeData.properties.user, nodeData.properties.counts4624, nodeData.properties.counts4625, nodeData.properties.counts4768,
          nodeData.properties.counts4769, nodeData.properties.counts4776, nodeData.properties.detect
        ]);
        starttime = dateData.properties.start;
        endtime = dateData.properties.end;
      },
      onCompleted: function() {
        session.close();
        var canvasArray = addCanvas(users);
        var startDate = parseWallClock(starttime);
        var rangeHours = Math.floor((parseWallClock(endtime).getTime() - parseWallClock(starttime).getTime()) / (1000 * 60 * 60)) + 1;
        for (i = 1; i <= rangeHours; i++) {
          dates.push(formatDateUTC(startDate))
          startDate.setUTCHours(startDate.getUTCHours() + 1);
        }

        for (i = 0; i < users.length; i++) {
          var ctx = canvasArray[i].getContext("2d");
          chartArray[i] = new Chart(ctx, {
            type: "line",
            data: {
              labels: dates,
              datasets: [{
                  label: "4624",
                  borderColor: "rgb(141, 147, 200)",
                  backgroundColor: "rgb(141, 147, 200)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][1].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                },
                {
                  label: "4625",
                  borderColor: "rgb(89, 195, 225)",
                  backgroundColor: "rgb(89, 195, 225)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][2].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                },
                {
                  label: "4768",
                  borderColor: "rgb(30, 44, 92)",
                  backgroundColor: "rgb(30, 44, 92)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][3].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                },
                {
                  label: "4769",
                  borderColor: "rgb(1, 96, 140)",
                  backgroundColor: "rgb(1, 96, 140)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][4].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                },
                {
                  label: "4776",
                  borderColor: "rgb(0, 158, 150)",
                  backgroundColor: "rgb(0, 158, 150)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][5].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                },
                {
                  label: "Anomaly Score",
                  borderColor: "rgb(230, 0, 57)",
                  backgroundColor: "rgb(230, 0, 57)",
                  pointHoverBorderColor: "rgb(255, 0, 0)",
                  tension: 0,
                  fill: false,
                  data: users[i][6].split(","),
                  pointRadius: 5,
                  pointHoverRadius: 10,
                  yAxisID: "y-right",
                },
              ]
            },
            options: {
              responsive: true,
              plugins: {
                legend: {
                  position: "bottom",
                  labels: {
                    font: {
                      size: 15
                    }
                  }
                },
                title: {
                  display: true,
                  font: {
                    size: 18
                  },
                  text: users[i][0]
                }
              },
              scales: {
                x: {
                  display: true,
                  title: {
                    display: true,
                    font: {
                      size: 15
                    },
                    text: "Date"
                  }
                },
                y: {
                  display: true,
                  title: {
                    display: true,
                    font: {
                      size: 15
                    },
                    text: "Count"
                  }
                },
                "y-right": {
                  display: true,
                  type: "linear",
                  position: "right",
                  title: {
                    display: true,
                    font: {
                      size: 15
                    },
                    text: "Score"
                  },
                  max: 20
                }
              },
              elements: {
                point: {
                  pointStyle: "crossRot"
                },
                line: {
                  tension: 0
                }
              }
            }
          });
        }

        var timelineElem = document.getElementById("cy");
        timelineElem.innerHTML = "";
      },
      onError: function(error) {
        searchError();
        console.log("Error: ", error);
      }
    });
}

function addCanvas(users) {
  var canvasArray = new Array();
  var obj = document.getElementById("addcanvas");
  obj.textContent = null;

  for (i = 1; i <= users.length; i++) {
    var canvas = document.createElement("canvas");
    canvas.id = "canvas" + i;
    canvas.style = "height:400px;";
    canvasArray.push(canvas);

    obj.appendChild(canvas);
  }

  return canvasArray;
}

function createAlltimeline() {
  var queryStr = 'MATCH (date:Date) MATCH (user:Username) RETURN date, user';
  var gtype = document.getElementById("timelineTypes").checked;
  if (gtype) {
    createTimeline(queryStr, "all");
  } else {
    createTimelineGraph(queryStr);
  }
}

function searchTimeline() {
  var selectVal = document.getElementById("InputSelect").value;
  var setStr = document.getElementById("query-input").value;

  if (selectVal == "Username") {
    whereStr = 'user.user CONTAINS "' + escapeCypher(setStr) + '" ';
  } else {
    searchError();
    return;
  }

  for (i = 1; i <= Math.min(currentNumber, 10); i++) {
    if (document.getElementById("query-input" + i) && document.getElementById("query-input" + i).value) {
      if (document.getElementById("InputSelect" + i).value == "Username") {
        whereStr += 'or user.user CONTAINS "' + escapeCypher(document.getElementById("query-input" + i).value) + '" ';
      } else {
        searchError();
      }
    }
  }
  var queryStr = 'MATCH (date:Date) MATCH (user:Username) WHERE (' + whereStr + ') RETURN date, user';
  var gtype = document.getElementById("timelineTypes").checked;
  if (gtype) {
    createTimeline(queryStr, "search");
  } else {
    createTimelineGraph(queryStr);
  }
}

function clickTimeline(setStr) {
  whereStr = 'user.user CONTAINS "' + escapeCypher(setStr) + '" ';

  var queryStr = 'MATCH (date:Date) MATCH (user:Username) WHERE (' + whereStr + ') RETURN date, user';
  var gtype = document.getElementById("timelineTypes").checked;
  if (gtype) {
    createTimeline(queryStr, "search");
  } else {
    createTimelineGraph(queryStr);
  }
}

/*
logdeleteCheck
push alert if the event log had deleted.
*/
function logdeleteCheck() {
  var queryStr = "MATCH (date:Deletetime) RETURN date";
  var ddata = "";

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        ddata = record.get("date");
      },
      onCompleted: function() {
        session.close();
        if (ddata.length != 0) {
          delDate = ddata.properties.date;
          delDomain = ddata.properties.domain;
          delUser = ddata.properties.user;

          var elemMsg = document.getElementById("error");
          elemMsg.innerHTML =
            '<div class="alert alert-danger alert-dismissible mt-3" id="alertfadeout" role="alert"><button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close">\
            </button><strong>IMPORTANT</strong>: Delete Event Log has detected! If you have not deleted the event log, the attacker may have deleted it.\
            <br>DATE: ' + delDate + '  DOMAIN: ' + delDomain + '  USERNAME: ' + delUser + '</div>';
        }
      },
      onError: function(error) {
        console.log("Error: ", error);
      }
    });
}

/*
searchError
push alert if search has failed.
*/
function searchError() {
  var elemMsg = document.getElementById("error");
  elemMsg.innerHTML =
    '<div class="alert alert-warning alert-dismissible mt-3" id="alertfadeout" role="alert"><button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close">\
    </button><strong>WARNING</strong>: Search failed!</div>';
  $(document).ready(function() {
    $('#alertfadeout').fadeIn(2000).delay(4000).fadeOut(2000);
  });
}

/*
file_upload
Upload EVTX file or XML file to LogonTracer Server.
*/
function file_upload() {
  var upfile = document.getElementById("lefile");
  var timezone = document.getElementById("utcTime").value;
  var logtype = document.getElementById("logType").value;
  var addlog = document.getElementById("add_log").checked;
  var sigmascan = document.getElementById("sigma_scan").checked;

  if (timezone == "Time Zone") {
    document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Please set the time zone of the event logs.</div>';
  } else {
    document.getElementById("uploadBar").innerHTML = '';
    document.getElementById("status").innerHTML = '';

    var formData = new FormData();
    for (var i = 0; i < upfile.files.length; i++) {
      sendFile = "file" + i
      formData.append(sendFile, upfile.files[i]);
    }
    formData.append("timezone", timezone);
    formData.append("logtype", logtype);
    formData.append("addlog", addlog);
    formData.append("sigmascan", sigmascan);
    formData.append("casename", caseName);
    var xmlhttp = new XMLHttpRequest();
    xmlhttp.upload.addEventListener("progress", progressHandler, false);
    xmlhttp.addEventListener("load", completeHandler, false);
    xmlhttp.addEventListener("error", errorHandler, false);
    xmlhttp.addEventListener("abort", abortHandler, false);
    xmlhttp.open("POST", "upload", true);
    xmlhttp.setRequestHeader('X-CSRFToken', getCsrfToken());
    xmlhttp.send(formData);
  }
}

/*
load_eventlog
Load event log from Elasticsearch server.
*/
function load_eventlog() {
  if (!document.getElementById("from-date-time").value) {
    var fromDateTime = "false";
  } else {
    var fromDateTime = formatDateTime(new Date(document.getElementById("from-date-time").value));
  }

  if (!document.getElementById("to-date-time").value) {
    var toDateTime = "false";
  } else {
    var toDateTime = formatDateTime(new Date(document.getElementById("to-date-time").value));
  }

  var timezone = document.getElementById("utcTimeES").value;
  var es_server = document.getElementById("es-ip-input").value;
  var addlog = document.getElementById("add_logES").checked;
  var addes = document.getElementById("add_es").checked;

  if (timezone == "Time Zone") {
    document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Please set the time zone of the event logs.</div>';
  } else {
    document.getElementById("uploadBarES").innerHTML = '';
    document.getElementById("statusES").innerHTML = '';

    var formData = new FormData();
    formData.append("fromdatetime", fromDateTime);
    formData.append("todatetime", toDateTime);
    formData.append("timezone", timezone);
    formData.append("es_server", es_server);
    formData.append("addlog", addlog);
    formData.append("casename", caseName);
    formData.append("addes", addes);
    var xmlhttp = new XMLHttpRequest();
    xmlhttp.upload.addEventListener("progress", progressHandlerES, false);
    xmlhttp.addEventListener("load", completeHandlerES, false);
    xmlhttp.addEventListener("error", errorHandlerES, false);
    xmlhttp.addEventListener("abort", abortHandlerES, false);
    xmlhttp.open("POST", "esload", true);
    xmlhttp.setRequestHeader('X-CSRFToken', getCsrfToken());
    xmlhttp.send(formData);
  }
}

function progressHandler(event) {
  var percent = (event.loaded / event.total) * 100;
  document.getElementById("uploadBar").innerHTML = '<h4>Upload ...</h4><div class="progress"><div class="progress-bar progress-bar-striped active" role="progressbar" style="width: ' + Math.round(percent) + '%;">' + Math.round(percent) + '%</div></div>';
}

var parse_status = false;

/*
uploadResponseError
Return an error message for an upload/load response that is not a plain SUCCESS/FAIL,
or null when the response is one of those.
*/
function uploadResponseError(xhr) {
  var body = (xhr.responseText || "").trim();
  if (xhr.status == 413) {
    return "File too large (LOGONTRACER_MAX_UPLOAD_MB).";
  }
  if (xhr.status == 401) {
    return "Login expired (server restarted?). Reload the page and log in again.";
  }
  if (xhr.status == 400) {
    return "Request rejected (CSRF token / session expired). Reload the page and log in again.";
  }
  if (xhr.status == 429) {
    return "Too many requests. Wait a moment and try again.";
  }
  if (xhr.status != 200) {
    return "Server returned HTTP " + xhr.status + ". Check the server console and logs/application.log.";
  }
  // A redirect to the login page also ends in HTTP 200, with HTML instead of SUCCESS/FAIL.
  if (body != "SUCCESS" && body != "FAIL") {
    return "Unexpected server response (session expired?). Reload the page and log in again.";
  }
  return null;
}

function completeHandler(event) {
  var xhr = event.target;
  var err = uploadResponseError(xhr);
  if (err) {
    document.getElementById("uploadBar").innerHTML = '';
    document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: ' + escapeHtml(err) + '</div>';
    return;
  }
  if (xhr.responseText.trim() == "FAIL") {
    document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Upload Failed! Check the server console and logs/application.log.</div>';
    return;
  }
  parse_status = false;
  parse_polls = 0;
  document.getElementById("uploadBar").innerHTML = '<h4>Upload ...</h4><div class="progress"><div class="progress-bar progress-bar-success progress-bar-striped" role="progressbar" style="width: 100%;">Waiting ...</div></div>';
  var loop = function() {
    if (parse_status == false) {
      parseEVTX();
      setTimeout(loop, 2000);
    }
  }
  loop();
}

function errorHandler(event) {
  document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Upload Failed!</div>';
}

function abortHandler(event) {
  document.getElementById("status").innerHTML = '<div class="alert alert-info">Upload Aborted</div>';
}

function progressHandlerES(event) {
  var percent = (event.loaded / event.total) * 100;
  document.getElementById("uploadBarES").innerHTML = '<h4>Wait ...</h4><div class="progress"><div class="progress-bar progress-bar-striped active" role="progressbar" style="width: ' + Math.round(percent) + '%;">' + Math.round(percent) + '%</div></div>';
}

function completeHandlerES(event) {
  var xhr = event.target;
  var err = uploadResponseError(xhr);
  if (err) {
    document.getElementById("uploadBarES").innerHTML = '';
    document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: ' + escapeHtml(err) + '</div>';
    return;
  }
  if (xhr.responseText.trim() == "FAIL") {
    document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Failed!</div>';
    return;
  }
  parse_status = false;
  document.getElementById("uploadBarES").innerHTML = '<h4>Wait ...</h4><div class="progress"><div class="progress-bar progress-bar-success progress-bar-striped" role="progressbar" style="width: 100%;">Waiting ...</div></div>';
  var loop = function() {
    if (parse_status == false) {
      parseES();
      setTimeout(loop, 2000);
    }
  }
  loop();
}

function errorHandlerES(event) {
  document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Load error!</div>';
}

function abortHandlerES(event) {
  document.getElementById("statusES").innerHTML = '<div class="alert alert-info">Load Aborted</div>';
}

/*
parseEVTX
Get EVTX parsing progress from log.
*/
var parse_polls = 0;

/*
lastLogLine
Last non-empty line of the parser log ("Now loading" lines are separated by \r).
*/
function lastLogLine(text) {
  var lines = text.split(/\r\n|\r|\n/).filter(function(l) { return l.trim() != ""; });
  return lines.length ? lines[lines.length - 1] : "";
}

function parseEVTX() {
  var xmlhttp2 = new XMLHttpRequest();
  xmlhttp2.open("GET", "/log");
  xmlhttp2.onreadystatechange = function() {
    if (xmlhttp2.readyState != 4 || parse_status) {
      return;
    }
    if (xmlhttp2.status != 200) {
      document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: logontracer.log status =  ' + xmlhttp2.status + '</div>';
      parse_status = true;
      return;
    }
    var text = xmlhttp2.responseText || "";
    var total = text.match(/Last record number is (\d+)/);
    var nowdata = lastLogLine(text);
    parse_polls++;
    if (nowdata.indexOf("Script end") != -1) {
      document.getElementById("uploadBar").innerHTML = '<h4>Parsing  ...</h4><div class="progress"><div class="progress-bar progress-bar-success progress-bar-striped" role="progressbar" style="width: 100%;">SUCCESS</div></div>';
      document.getElementById("status").innerHTML = '<div class="alert alert-info"><strong>Import Success</strong>: You need to reload the web page.</div>';
      parse_status = true;
    } else if (nowdata.indexOf("[!]") != -1 || text.indexOf("Traceback (most recent call last)") != -1) {
      document.getElementById("status").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: EVTX parse Failed! ' + escapeHtml(nowdata) + ' (see /log)</div>';
      parse_status = true;
    } else if (nowdata.indexOf("Now loading") != -1) {
      var recordnum = parseInt((nowdata.match(/Now loading (\d+)/) || [0, 0])[1], 10);
      var label;
      var percent = 100;
      if (total && parseInt(total[1], 10) > 0) {
        percent = Math.min(100, Math.round(recordnum / parseInt(total[1], 10) * 100));
        label = percent + '%';
      } else {
        label = recordnum + ' records';
      }
      document.getElementById("uploadBar").innerHTML = '<h4>Parsing  ...</h4><div class="progress"><div class="progress-bar progress-bar-striped active" role="progressbar" style="width: ' + percent + '%;">' + label + '</div></div>';
    } else if (text == "" && parse_polls > 30) {
      // 60 s without any output: the parser most likely did not start.
      document.getElementById("status").innerHTML = '<div class="alert alert-warning"><strong>WARNING</strong>: No parser output after 60 s. Check the server console and logs/application.log.</div>';
      parse_status = true;
    }
  }
  xmlhttp2.send();
}

function parseES() {
  var xmlhttp2 = new XMLHttpRequest();
  xmlhttp2.open("GET", "/log");
  xmlhttp2.send();
  xmlhttp2.onreadystatechange = function() {
    if (xmlhttp2.readyState == 4) {
      if (xmlhttp2.status == 200) {
        var nowdata = lastLogLine(xmlhttp2.responseText || "");
        if (nowdata.indexOf("Now loading") != -1) {
          var recordnum = nowdata.split(" ")[3];
          document.getElementById("uploadBarES").innerHTML = '<h4>Parsing process ...</h4><div class="progress"><div class="progress-bar progress-bar-striped active" role="progressbar" style="width: 100%;">' + recordnum + ' record</div></div>';
        } else if (nowdata.indexOf("Script end") != -1) {
          document.getElementById("uploadBarES").innerHTML = '<h4>End  ...</h4><div class="progress"><div class="progress-bar progress-bar-success progress-bar-striped" role="progressbar" style="width: 100%;">SUCCESS</div></div>';
          document.getElementById("statusES").innerHTML = '<div class="alert alert-info"><strong>Import Success</strong>: You need to reload the web page.</div>';
          parse_status = true;
        } else if (nowdata.indexOf("[!]") != -1) {
          document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: Load error from Elasticsearch! Please check log.</div>';
          parse_status = true;
        }
      } else {
        document.getElementById("statusES").innerHTML = '<div class="alert alert-danger"><strong>ERROR</strong>: logontracer.log status =  ' + xmlhttp2.status + '</div>';
        parse_status = true;
      }
    }
  }
}

/*
loaddate
load date info from neo4j
*/
function loaddate() {
  var queryStr = 'MATCH (date:Date) RETURN date';

  var session = driver.session({database: caseName});
  session.run(queryStr)
    .subscribe({
      onNext: function(record) {
        dateData = record.get("date");
        starttime = dateData.properties.start;
        endtime = dateData.properties.end;
      },
      onCompleted: function() {
        session.close();
        var minDate = new Date(starttime);
        var maxDate = new Date(endtime);
        maxDate.setTime(maxDate.getTime() + 3600000);

        var minDay = new Date(starttime);
        var maxDay = new Date(endtime);
        var setminDate = new Date(minDay.getFullYear(), minDay.getMonth(), minDay.getDate())
        minDay.setTime(setminDate.getTime());
        var setmaxDate = new Date(maxDay.getFullYear(), maxDay.getMonth(), maxDay.getDate())
        maxDay.setTime(setmaxDate.getTime());

        $('.fromdate').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD HH:00:00",
          useCurrent: false,
          defaultDate: minDate,
          maxDate: maxDate,
          minDate: minDate
        });

        $('.todate').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD HH:00:00",
          useCurrent: false,
          defaultDate: maxDate,
          maxDate: maxDate,
          minDate: minDate
        });

        $('.fromday').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD",
          useCurrent: false,
          defaultDate: minDay,
          maxDate: maxDay,
          minDate: minDay
        });

        $('.today').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD",
          useCurrent: false,
          defaultDate: maxDay,
          maxDate: maxDay,
          minDate: minDay
        });

        $('.fromdatetime').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD HH:mm:ss",
          useCurrent: false
        });

        $('.todatetime').datetimepicker({
          locale: "en",
          format: "YYYY-MM-DD HH:mm:ss",
          useCurrent: false
        });
      },
      onError: function(error) {
        console.log("Error: ", error);
      }
    });
}

/*
parseWallClock
Parse a "YYYY-MM-DD[ HH:MM:SS]" wall-clock value (in the time zone chosen with -z at import) as UTC.
The backend stores event.date with calendar.timegm on the same wall-clock value, so filters and the
timeline do not depend on the browser's or the server's time zone, nor shift on DST days.
*/
function parseWallClock(value) {
  if (!value) {
    return new Date(NaN);
  }
  var v = String(value).trim().replace(" ", "T");
  if (v.length == 10) {
    v += "T00:00:00";
  }
  return new Date(v + "Z");
}

function wallClockEpoch(value) {
  return parseWallClock(value).getTime() / 1000;
}

var formatDateUTC = function(date) {
  return date.toISOString().slice(0, 13).replace("T", " ") + ":00:00";
};

var formatDate = function(date) {
  format = "YYYY-MM-DD hh:00:00";
  format = format.replace(/YYYY/g, date.getFullYear());
  format = format.replace(/MM/g, ('0' + (date.getMonth() + 1)).slice(-2));
  format = format.replace(/DD/g, ('0' + date.getDate()).slice(-2));
  format = format.replace(/hh/g, ('0' + date.getHours()).slice(-2));

  return format;
};

var formatDateTime = function(date) {
  format = "YYYY-MM-DDThh:mm:ss";
  format = format.replace(/YYYY/g, date.getFullYear());
  format = format.replace(/MM/g, ('0' + (date.getMonth() + 1)).slice(-2));
  format = format.replace(/DD/g, ('0' + date.getDate()).slice(-2));
  format = format.replace(/hh/g, ('0' + date.getHours()).slice(-2));
  format = format.replace(/mm/g, ('0' + date.getMinutes()).slice(-2));
  format = format.replace(/ss/g, ('0' + date.getSeconds()).slice(-2));

  return format;
};
