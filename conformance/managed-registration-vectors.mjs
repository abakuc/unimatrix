export function exercise(run) {
 let state='{"records":[]}';
 const actor={tenant:'workspace-a',user:'alice',role:'member',expires:100};
 const proposal={kind:'new_proof',name:'Snapshot convergence',purpose:'Generic model, not application correctness',package:'umx:1:package:sha256:8f1fb9f44b46f874800920faf9d7b81ace375c1e44e4a7f6b745490ad869b8ca',parent_package:null,sources:['https://github.com/abakuc/unimatrix/tree/main/knowledge/snapshot-convergence'],evidence_methods:['mathematical'],assumptions:'Delivery, version bound and consistent payloads',reproduction:'Use the pinned native comparator',licence:'MIT',attribution:'Abakuc',project_references:[],disclosure_authorised:true};
 function call(name,action,ok=true,overrides={}) {const r=run(name,JSON.stringify({tenant:'workspace-a',actor:{...actor},now:20,state,action,...overrides}),ok);if(ok)state=r.result.state;return r.result;}
 const first=call('submit',{operation:'submit',proposal}).views[0];
 if(call('retry',{operation:'submit',proposal}).views[0].id!==first.id)throw Error('retry changed ID');
 actor.user='bob';call('private-query',{operation:'query',id:first.id},false);
 const review={operation:'review',id:first.id,expected_sequence:0,decision:'ready_for_catalogue_review',note:'Workspace review only'};
 call('member-review',review,false);actor.role='admin';call('review',review);call('review-retry',review);
 call('stale-review',{...review,note:'different'},false);
 actor.user='alice';call('self-review',{...review,expected_sequence:1},false);
 const next=call('correction',{operation:'revise',id:first.id,proposal}).views[0];
 if(next.review_sequence!==0||next.id===first.id)throw Error('correction inherited authority');
 call('wrong-tenant',null,false,{tenant:'workspace-b'});
 call('expired',null,false,{now:100});
 call('overlong-actor',null,false,{actor:{...actor,expires:60021}});
 call('list',null);
 call('invalid-disclosure',{operation:'submit',proposal:{...proposal,disclosure_authorised:false}},false);
 call('malformed-state',null,false,{state:'{"records":[{}]}'});
}
