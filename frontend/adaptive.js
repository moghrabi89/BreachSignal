"use strict";
(function(){
  var KEY="breachsignal_api_key";
  var requestSeq=0;
  var runs=[];
  var selectedRun="";
  function byId(id){return document.getElementById(id);}
  function key(){try{return window.sessionStorage.getItem(KEY)||"";}catch(error){return "";}}
  function node(tag,className,text){
    var element=document.createElement(tag);
    if(className)element.className=className;
    if(text!==undefined&&text!==null)element.textContent=String(text);
    return element;
  }
  function clear(element){while(element&&element.firstChild)element.removeChild(element.firstChild);}
  function fmtNumber(value){var n=Number(value);return new Intl.NumberFormat("en-US").format(Number.isFinite(n)?n:0);}
  function fmtTime(value){
    if(!value)return "—";
    var date=new Date(value);
    if(Number.isNaN(date.getTime()))return String(value);
    return new Intl.DateTimeFormat("ar-JO",{dateStyle:"medium",timeStyle:"short"}).format(date);
  }
  function statusLabel(value){
    var labels={CREATED:"تم الإنشاء",RUNNING:"قيد التشغيل",COMPLETED:"مكتملة",FAILED:"فشلت",SATURATED:"وصلت إلى التشبع",OPEN:"مفتوحة",SUPPORTED:"مدعومة",WEAKENED:"أضعفها الدليل",CONTRADICTED:"تعارضها أدلة",CONFIRMED:"مؤكدة بالأدلة",REJECTED:"مرفوضة",SELECTED:"مختار",SKIPPED:"متخطى",BLOCKED:"محجوب بالسياسة",DEFERRED:"مؤجل",EXECUTED_YIELD:"نُفّذ وأنتج دليلاً",EXECUTED_NO_YIELD:"نُفّذ دون دليل جديد",SKIPPED_DUPLICATE:"تخطي لتكرار الإجراء",BLOCKED_SCOPE:"محجوب خارج النطاق"};
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function actionLabel(value){
    var labels={SURFACE_RECHECK:"إعادة فحص السطح",DNS_RECHECK:"إعادة فحص DNS",BOUNDED_DNS_RETRY:"إعادة محاولة DNS محدودة",EXTERNAL_SCAN_RECHECK:"إعادة فحص خارجي",SATURATION_REVIEW:"مراجعة التشبع"};
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function hypothesisLabel(value){
    var labels={NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW:"نطاق فرعي جديد يحتاج مراجعة السطح",TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT:"تقنية مكشوفة تحتاج سياقاً إضافياً",DNS_HYGIENE_GAP:"فجوة محتملة في نظافة DNS",EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION:"إشارة فحص خارجي تحتاج ربطاً",SURFACE_CHANGE_REQUIRES_RETEST:"تغير في السطح يحتاج إعادة تحقق"};
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function stopLabel(value){
    var labels={COMPLETED:"اكتملت الدورة دون حاجة إلى إجراء إضافي.",NO_MATERIAL_DELTA:"لم تتغير الأدلة بصورة مادية، لذلك أُغلقت الفروع الزائدة.",REPEATED_NO_YIELD:"تكررت إجراءات دون إنتاج دليل جديد، فتم إيقاف الفرع.",DUPLICATE_OR_RETRY_SATURATION:"الإجراءات المتبقية مكررة أو بلغت حد إعادة المحاولة.",HYPOTHESES_CLOSED:"كل الفرضيات ذات الصلة أصبحت مغلقة.",MAX_COLLECTOR_EXECUTIONS:"تم بلوغ الحد الآمن لعدد عمليات الجمع في الدورة.",MAX_PLANNER_ITERATIONS:"تم بلوغ الحد الآمن لعدد دورات التخطيط.",RUN_TIMEOUT:"توقفت الدورة عند حد الزمن الآمن.",CANCELLED:"أُلغيت الدورة قبل استكمال التنفيذ.",NO_SELECTED_ACTION:"لم يجد المخطط إجراءً تالياً مبرراً."};
    var normalized=String(value||"").toUpperCase();
    if(labels[normalized])return labels[normalized];
    if(normalized.indexOf("FAILED:")===0)return "فشلت الدورة أثناء التنفيذ؛ راجع سجل التدقيق.";
    return String(value||"—");
  }
  function originBadge(value){
    var origin=String(value||"NONE").toUpperCase();
    var className=origin==="LIVE"?"badge badge-live":origin==="SIMULATED"?"badge badge-demo":"badge";
    return node("span",className,origin==="NONE"?"N/A":origin);
  }
  async function api(path){
    var headers={};
    var token=key();
    if(token)headers["X-API-Key"]=token;
    return fetch(path,{headers:headers});
  }
  async function errorText(response){
    try{
      var data=await response.json();
      if(data&&typeof data.detail==="string")return data.detail;
      return "HTTP "+response.status;
    }catch(error){return "HTTP "+response.status;}
  }
  function state(kind,title,detail){
    var container=byId("adaptive-intelligence-content");
    if(!container)return;
    clear(container);
    var box=node("div","adaptive-state "+kind);
    box.appendChild(node("strong","",title));
    if(detail)box.appendChild(node("span","",detail));
    container.appendChild(box);
  }
  function panel(tag,title){
    var section=node("div","cyber-panel adaptive-section");
    var header=node("div","panel-header");
    var group=node("div");
    group.appendChild(node("span","panel-tag",tag));
    group.appendChild(node("h3","",title));
    header.appendChild(group);
    section.appendChild(header);
    return section;
  }
  function badge(text,className){return node("span","badge "+(className||""),text);}
  function summaryCard(label,value,sub){
    var card=node("div","adaptive-summary-card");
    card.appendChild(node("span","",label));
    card.appendChild(node("strong","",value));
    card.appendChild(node("small","",sub));
    return card;
  }
  function table(headers,rows){
    var shell=node("div","table-responsive adaptive-table-shell");
    var tbl=node("table","cyber-table");
    var thead=node("thead");
    var hr=node("tr");
    headers.forEach(function(text){hr.appendChild(node("th","",text));});
    thead.appendChild(hr);tbl.appendChild(thead);
    var tbody=node("tbody");
    rows.forEach(function(cells){
      var tr=node("tr",cells.className||"");
      cells.values.forEach(function(value){
        var td=node("td");
        if(value instanceof Node)td.appendChild(value);else td.textContent=String(value===undefined?"—":value);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);shell.appendChild(tbl);return shell;
  }
  function originCell(item){
    var wrap=node("div","adaptive-origin-cell");
    wrap.appendChild(originBadge(item&&item.provenance?item.provenance.data_origin:"NONE"));
    return wrap;
  }
  function textPair(primary,secondary){
    var wrap=node("div");
    wrap.appendChild(node("strong","",primary||"—"));
    if(secondary)wrap.appendChild(node("small","",secondary));
    return wrap;
  }
  function updateRunSelect(){
    var select=byId("adaptive-run-select");
    if(!select)return;
    clear(select);
    if(!runs.length){select.appendChild(new Option("لا توجد دورات بعد",""));return;}
    runs.forEach(function(item){
      var option=new Option(item.target+" · "+statusLabel(item.status)+" · "+fmtTime(item.created_at),item.id);
      option.selected=item.id===selectedRun;
      select.appendChild(option);
    });
  }
  function render(payload){
    var container=byId("adaptive-intelligence-content");
    if(!container)return;
    clear(container);
    var detail=payload.detail||{};
    var run=detail.run||{};
    var counts=detail.counts||{};
    var delta=detail.material_delta||{};
    var loop=run.provenance&&run.provenance.adaptive_loop_result?run.provenance.adaptive_loop_result:{};
    var observations=(payload.observations||[]).filter(function(item){return item.observation_type!=="COLLECTOR_RAW";});
    var hypotheses=payload.hypotheses||[];
    var decisions=payload.decisions||[];
    var groups=[
      ["added_entities","كيانات جديدة"],["removed_entities","كيانات اختفت"],["added_relationships","علاقات جديدة"],["removed_relationships","علاقات اختفت"],["added_observations","ملاحظات جديدة"],["removed_observations","ملاحظات اختفت"],["changed_observations","ملاحظات تغيّرت"]
    ];
    var materialCount=groups.reduce(function(sum,item){var list=Array.isArray(delta[item[0]])?delta[item[0]]:[];return sum+list.length;},0);
    var summary=node("div","adaptive-summary-grid");
    summary.appendChild(summaryCard("حالة الدورة",statusLabel(run.status),run.target||"—"));
    summary.appendChild(summaryCard("التغييرات المادية",fmtNumber(materialCount),delta.is_first_run?"أول baseline لهذا الهدف":"مقارنة بالدورة السابقة"));
    summary.appendChild(summaryCard("الأدلة المرصودة",fmtNumber(counts.observations||observations.length),fmtNumber(observations.length)+" ملاحظة قابلة للعرض"));
    summary.appendChild(summaryCard("الفرضيات",fmtNumber(counts.hypotheses||hypotheses.length),"ليست findings مؤكدة تلقائياً"));
    summary.appendChild(summaryCard("قرارات المخطط",fmtNumber(counts.planner_decisions||decisions.length),fmtNumber(loop.collector_executions||0)+" تنفيذ collector"));
    summary.appendChild(summaryCard("سلامة القراءة",detail.integrity_ok?"PASS":"CHECK","SQLite schema v"+fmtNumber(detail.schema_version)));
    container.appendChild(summary);

    var changes=panel("WHAT_CHANGED","ما الذي تغيّر؟");
    changes.id="adaptive-material-section";
    var hasChanges=false;
    groups.forEach(function(group){
      var items=Array.isArray(delta[group[0]])?delta[group[0]]:[];
      if(!items.length)return;
      hasChanges=true;
      var card=node("div","adaptive-delta-card");
      var head=node("div","adaptive-delta-head");
      head.appendChild(node("strong","",group[1]));head.appendChild(badge(fmtNumber(items.length),"badge-cyan"));card.appendChild(head);
      var list=node("ul");
      items.slice(0,8).forEach(function(item){list.appendChild(node("li","",item));});
      card.appendChild(list);
      if(items.length>8)card.appendChild(node("small","","+ "+fmtNumber(items.length-8)+" تغييرات أخرى"));
      changes.appendChild(card);
    });
    if(!hasChanges)changes.appendChild(node("div","adaptive-inline-empty","لا يوجد تغير مادي مقارنة بالحالة السابقة."));
    container.appendChild(changes);

    var evidence=panel("EVIDENCE","الأدلة المرصودة");
    evidence.id="adaptive-evidence-section";
    if(observations.length){
      var evidenceRows=observations.slice(0,80).map(function(item){
        return {values:[originCell(item),item.observation_type||"—",textPair(item.natural_key,item.collector),Math.round(Number(item.confidence||0)*100)+"%",fmtTime(item.observed_at)]};
      });
      evidence.appendChild(table(["الأصل","نوع الدليل","القيمة / المصدر","الثقة","الرصد"],evidenceRows));
    }else evidence.appendChild(node("div","adaptive-inline-empty","لا توجد ملاحظات دليل قابلة للعرض في هذه الدورة."));
    evidence.appendChild(node("p","scan-footnote","الحمولات الخام للـcollectors محجوبة عمداً؛ تعرض الصفحة الملاحظات المطبّعة فقط."));
    container.appendChild(evidence);

    var hypothesisPanel=panel("WHAT_WE_SUSPECT","ماذا تشتبه به BreachSignal؟");
    hypothesisPanel.id="adaptive-hypotheses-section";
    if(hypotheses.length){
      var hypothesisRows=hypotheses.map(function(item){
        return {values:[badge(statusLabel(item.state),"adaptive-status-"+String(item.state||"").toLowerCase()),textPair(hypothesisLabel(item.type),item.type),item.entity||"—",Math.round(Number(item.confidence||0)*100)+"%",fmtNumber(item.supporting_evidence_count)+" دعم · "+fmtNumber(item.contradicting_evidence_count)+" تعارض",item.rationale||"—"]};
      });
      hypothesisPanel.appendChild(table(["الحالة","الفرضية","الكيان","الثقة","الأدلة","التفسير"],hypothesisRows));
    }else hypothesisPanel.appendChild(node("div","adaptive-inline-empty","لم تنشئ القواعد فرضية مبررة من الأدلة الحالية."));
    container.appendChild(hypothesisPanel);

    var decisionsPanel=panel("WHY_THIS_ACTION","لماذا اختار المخطط هذه الإجراءات؟");
    decisionsPanel.id="adaptive-decisions-section";
    if(decisions.length){
      var decisionRows=decisions.map(function(item){
        var target=item.input&&item.input.target?item.input.target:run.target;
        return {className:"decision-"+String(item.decision||"").toLowerCase(),values:[badge(statusLabel(item.decision),"adaptive-decision-"+String(item.decision||"").toLowerCase()),textPair(actionLabel(item.action),item.collector),target||"—",item.reason||item.rationale||"—",item.policy_profile||item.policy_class||"—",statusLabel(item.status)]};
      });
      decisionsPanel.appendChild(table(["القرار","الإجراء","الهدف","السبب","السياسة","حالة التنفيذ"],decisionRows));
    }else decisionsPanel.appendChild(node("div","adaptive-inline-empty","لا توجد قرارات مخطط محفوظة لهذه الدورة."));
    container.appendChild(decisionsPanel);

    var stop=node("div","cyber-panel adaptive-stop-panel");
    stop.id="adaptive-stop-section";
    var stopText=node("div");
    stopText.appendChild(node("span","panel-tag","WHY_IT_STOPPED"));
    stopText.appendChild(node("h3","","لماذا توقفت الدورة؟"));
    stopText.appendChild(node("p","",stopLabel(loop.stop_reason||run.status)));
    var meta=node("div","adaptive-stop-meta");
    meta.appendChild(node("span","","Iterations: "+fmtNumber(loop.iterations||0)));
    meta.appendChild(node("span","","Collector executions: "+fmtNumber(loop.collector_executions||0)));
    meta.appendChild(node("span","","Run: "+(run.id||"—")));
    meta.appendChild(node("span","","آخر تحديث: "+fmtTime(run.updated_at)));
    stop.appendChild(stopText);stop.appendChild(meta);container.appendChild(stop);
    updateRunSelect();
  }
  async function load(requestedRun){
    var sequence=++requestSeq;
    state("loading","جارٍ قراءة الحالة التكيفية…","يتم تحميل البيانات الملتزمة من SQLite.");
    try{
      var runsResponse=await api("/api/adaptive/runs?limit=50&offset=0");
      if(!runsResponse.ok)throw new Error(await errorText(runsResponse));
      var runsPayload=await runsResponse.json();
      if(sequence!==requestSeq)return;
      runs=Array.isArray(runsPayload.items)?runsPayload.items:[];
      if(!runs.length){selectedRun="";updateRunSelect();state("empty","لا توجد دورة تكيفية محفوظة بعد.","نفّذ فحصاً من تبويب فاحص النطاقات ثم عد إلى هنا.");return;}
      var requestedExists=runs.some(function(item){return item.id===requestedRun;});
      var selectedExists=runs.some(function(item){return item.id===selectedRun;});
      selectedRun=requestedExists?requestedRun:selectedExists?selectedRun:runs[0].id;
      updateRunSelect();
      var encoded=encodeURIComponent(selectedRun);
      var responses=await Promise.all([
        api("/api/adaptive/runs/"+encoded),
        api("/api/adaptive/runs/"+encoded+"/observations?limit=200&offset=0"),
        api("/api/adaptive/runs/"+encoded+"/hypotheses?limit=200&offset=0"),
        api("/api/adaptive/runs/"+encoded+"/decisions?limit=200&offset=0")
      ]);
      for(var i=0;i<responses.length;i++){if(!responses[i].ok)throw new Error(await errorText(responses[i]));}
      var bodies=await Promise.all(responses.map(function(response){return response.json();}));
      if(sequence!==requestSeq)return;
      render({detail:bodies[0],observations:Array.isArray(bodies[1].items)?bodies[1].items:[],hypotheses:Array.isArray(bodies[2].items)?bodies[2].items:[],decisions:Array.isArray(bodies[3].items)?bodies[3].items:[]});
    }catch(error){
      if(sequence!==requestSeq)return;
      state("error","تعذر تحميل الذكاء التكيفي.",String(error&&error.message?error.message:error));
    }
  }
  function bind(){
    var tab=byId("tab-btn-adaptive");
    if(tab)tab.addEventListener("click",function(){void load("");});
    var refresh=byId("btn-refresh-adaptive");
    if(refresh)refresh.addEventListener("click",function(){void load(selectedRun);});
    var select=byId("adaptive-run-select");
    if(select)select.addEventListener("change",function(){if(select.value)void load(select.value);});
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",bind);else bind();
})();